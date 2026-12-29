// etw/OutText.cpp -- human-readable renderers.
#include "etw/Out.h"
#include "etw/Wevt.h"
#include <cstdio>

namespace etw {

static std::string Msg(const ModuleEtw& m, uint32_t id) { auto it = m.msgs.find(id); return it == m.msgs.end() ? "" : it->second; }
static std::string One(std::string s, size_t n) { for (auto& c : s) if (c == '\n' || c == '\r') c = ' '; return s.size() > n ? s.substr(0, n - 3) + "..." : s; }
static std::string Fn(const ModuleEtw& m, uint32_t rva) { return m.module + "+0x" + Hex(rva).substr(2); }

void PrintSummary(const ModuleEtw& m, const OutOpts& o) {
    if (o.json) { printf("%s\n", ModuleJson(m, o).c_str()); return; }
    size_t me = 0; for (auto& p : m.providers) me += p.events.size();
    printf("// etw %s: %zu manifest provider(s) with %zu event(s)%s; %zu TraceLogging provider(s) with %zu event(s)\n", m.module.c_str(), m.providers.size(), me,
           m.msgSource.empty() ? "" : ("  [messages: " + m.msgSource + "]").c_str(), m.tl.providers.size(), m.tl.events.size());
    for (auto& n : m.notes) printf("// note: %s\n", n.c_str());
    for (size_t i = 0; i < m.providers.size(); ++i) { auto& p = m.providers[i];
        printf("manifest      %-52s {%s}  events %-4zu channels %zu keywords %zu tasks %zu templates %zu maps %zu\n", p.name.empty() ? "(unnamed)" : p.name.c_str(), p.guid.c_str(),
               p.events.size(), p.channels.size(), p.keywords.size(), p.tasks.size(), p.templates.size(), p.maps.size()); }
    for (size_t i = 0; i < m.tl.providers.size(); ++i) { auto& p = m.tl.providers[i]; size_t ne = 0; for (auto& e : m.tl.events) if (e.provider == (int)i) ++ne;
        printf("tracelogging  %-52s {%s}  events %-4zu%s\n", p.name.c_str(), p.guid.c_str(), ne, p.group.empty() ? "" : ("  group {" + p.group + "}").c_str()); }
    if (m.tl.found && m.tl.providers.size() > 1 && m.tl.events.size()) printf("// TraceLogging events: %zu (use `etw %s <provider>` to list them)\n", m.tl.events.size(), m.module.c_str());
    if (m.providers.empty() && !m.tl.found) printf("// no WEVT_TEMPLATE resource and no TraceLogging metadata (\"ETW0\" header) in this file\n");
}

static void Section(const char* title, size_t n) { if (n) printf("  %s (%zu)\n", title, n); }

void PrintProvider(const ModuleEtw& m, int idx, const OutOpts& o) {
    const Provider& p = m.providers[idx];
    printf("provider %s  {%s}  manifest in %s%s\n", p.name.empty() ? "(unnamed)" : p.name.c_str(), p.guid.c_str(), p.source.c_str(), p.msgId != 0xFFFFFFFFu && Msg(m, p.msgId).size() ? ("  -- " + One(Msg(m, p.msgId), 80)).c_str() : "");
    for (auto& r : m.mregs) if (r.provider == idx) printf("  registered by %s\n", Fn(m, r.fn).c_str());
    Section("channels", p.channels.size());
    for (auto& c : p.channels) printf("    %-3u %-60s flags 0x%X  %s\n", c.value, c.name.c_str(), c.flags, One(c.msg, 60).c_str());
    Section("levels", p.levels.size());
    for (auto& c : p.levels) printf("    %-3u %-30s %s\n", c.value, c.name.c_str(), One(c.msg, 60).c_str());
    Section("keywords", p.keywords.size());
    for (auto& c : p.keywords) printf("    0x%016llX  %-40s %s\n", (unsigned long long)c.mask, c.name.c_str(), One(c.msg, 60).c_str());
    Section("tasks", p.tasks.size());
    for (auto& c : p.tasks) printf("    %-4u %-40s %s\n", c.value, c.name.c_str(), One(c.msg, 60).c_str());
    Section("opcodes", p.opcodes.size());
    for (auto& c : p.opcodes) printf("    %-3u (task %u) %-30s %s\n", c.opcode, c.task, c.name.c_str(), One(c.msg, 60).c_str());
    Section("maps", p.maps.size());
    for (auto& c : p.maps) { printf("    %s %s:", c.bitmap ? "bitmap" : "valuemap", c.name.c_str());
        for (auto& e : c.entries) printf(" %u=%s", e.value, One(Msg(m, e.msgId), 40).c_str()); printf("\n"); }
    if (o.brief) { printf("  events (%zu) omitted by --brief\n", p.events.size()); return; }
    Section("events", p.events.size());
    printf("    %-6s %-3s %-4s %-18s %-5s %-5s %-18s %s\n", "id", "ver", "lvl", "task/opcode", "chan", "", "keywords", "message");
    size_t shown = 0;
    for (size_t i = 0; i < p.events.size(); ++i) { const Event& e = p.events[i];
        if (o.limit && shown++ >= o.limit) { printf("    ... %zu more (--limit)\n", p.events.size() - i); break; }
        std::string to = (e.taskName.empty() ? std::to_string(e.task) : e.taskName) + "/" + (e.opcodeName.empty() ? std::to_string(e.opcode) : e.opcodeName);
        printf("    %-6u %-3u %-4u %-18s %-5u %-5s 0x%016llX %s\n", e.id, e.version, e.level, One(to, 18).c_str(), e.channel, "", (unsigned long long)e.keywords, One(e.message, 90).c_str());
        std::string fl = FieldList(p, e); if (!fl.empty()) printf("           fields: %s\n", fl.c_str());
        if (o.sites) for (auto& s : m.msites) if (s.provider == idx && s.event == (int)i) printf("           written by %s%s\n", Fn(m, s.fn).c_str(), s.callsWrite ? "" : " (no EventWrite import call in it)"); }
}

void PrintTlProvider(const ModuleEtw& m, int idx, const OutOpts& o) {
    const TlProvider& p = m.tl.providers[idx];
    printf("tracelogging provider %s  {%s}%s  metadata at +0x%X\n", p.name.c_str(), p.guid.c_str(), p.group.empty() ? "" : ("  group {" + p.group + "}").c_str(), p.rva);
    for (uint32_t h : p.handles) printf("  handle at +0x%X\n", h);
    for (uint32_t r : p.registerFns) printf("  registered by %s\n", Fn(m, r).c_str());
    size_t shown = 0;
    for (auto& e : m.tl.events) { if (e.provider != idx) continue;
        if (o.limit && shown++ >= o.limit) { printf("  ... (--limit)\n"); break; }
        printf("  event %-48s level %u keyword 0x%llX opcode %u channel %u%s\n", e.name.c_str(), e.level, (unsigned long long)e.keyword, e.opcode, e.channel, e.tag ? (" tag 0x" + Hex(e.tag).substr(2)).c_str() : "");
        for (auto& f : e.fields) printf("      %s\n", FieldText(f).c_str());
        for (auto& s : e.sites) printf("      emitted by %s%s\n", Fn(m, s.fn).c_str(), s.callsWrite ? "" : "  (no EventWrite call in it)"); }
}

void PrintEventById(const ModuleEtw& m, const std::string& what, const OutOpts& o, bool& found) {
    char* end = nullptr; unsigned long id = strtoul(what.c_str(), &end, 0); bool num = end && !*end && !what.empty();
    for (size_t pi = 0; pi < m.providers.size(); ++pi) for (size_t i = 0; i < m.providers[pi].events.size(); ++i) {
        const Event& e = m.providers[pi].events[i]; if (!num || e.id != id) continue; found = true;
        printf("%s event %u v%u  level %u (%s)  task %s  opcode %s  keywords 0x%llX  channel %u %s\n  message: %s\n", m.providers[pi].name.c_str(), e.id, e.version, e.level, e.levelName.c_str(),
               e.taskName.c_str(), e.opcodeName.c_str(), (unsigned long long)e.keywords, e.channel, e.channelName.c_str(), e.message.c_str());
        std::string fl = FieldList(m.providers[pi], e); if (!fl.empty()) printf("  fields: %s\n", fl.c_str());
        for (auto& s : m.msites) if (s.provider == (int)pi && s.event == (int)i) printf("  written by %s\n", Fn(m, s.fn).c_str()); }
    std::string w = what; for (auto& c : w) c = (char)tolower((unsigned char)c);
    for (auto& e : m.tl.events) { std::string n = e.name; for (auto& c : n) c = (char)tolower((unsigned char)c);
        if (n.find(w) == std::string::npos) continue; found = true;
        printf("tracelogging event %s%s%s  level %u keyword 0x%llX\n", e.provider >= 0 ? m.tl.providers[e.provider].name.c_str() : "", e.provider >= 0 ? "/" : "", e.name.c_str(), e.level, (unsigned long long)e.keyword);
        for (auto& f : e.fields) printf("    %s\n", FieldText(f).c_str());
        for (auto& s : e.sites) printf("    emitted by %s\n", Fn(m, s.fn).c_str()); }
    (void)o;
}

} // namespace etw
