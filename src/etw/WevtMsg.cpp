// etw/WevtMsg.cpp -- MESSAGETABLE reader and resolution of ids / offsets to text.
#include "etw/Wevt.h"
#include "etw/Rd.h"

namespace etw {

bool ParseMessageTable(const uint8_t* d, size_t n, MessageMap& out) {
    Rd r(d, n); uint32_t nb = r.u32(0); if (nb > 65536 || !r.ok(4, (uint64_t)nb * 12)) return false;
    for (uint32_t b = 0; b < nb; ++b) {
        uint32_t lo = r.u32(4 + b * 12), hi = r.u32(8 + b * 12), at = r.u32(12 + b * 12);
        if (hi < lo || hi - lo > 1000000) continue;
        for (uint32_t id = lo; ; ++id) {
            if (!r.ok(at, 4)) break;
            uint16_t len = r.u16(at), fl = r.u16(at + 2); if (len < 4 || !r.ok(at, len)) break;
            std::string s;
            if (fl & 1) s = r.wstr(at + 4, (len - 4) / 2);
            else { s.assign((const char*)d + at + 4, len - 4); while (!s.empty() && s.back() == 0) s.pop_back(); }
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
            out[id] = s; at += len;
            if (id == hi) break;
        }
    }
    return true;
}

static const char* StdLevel(uint8_t l) {
    switch (l) { case 0: return "win:LogAlways"; case 1: return "win:Critical"; case 2: return "win:Error"; case 3: return "win:Warning";
                 case 4: return "win:Informational"; case 5: return "win:Verbose"; default: return ""; }
}

void ResolveMessages(Provider& p, const MessageMap& m) {
    auto msg = [&](uint32_t id) { auto it = m.find(id); return it == m.end() ? std::string() : it->second; };
    for (auto& c : p.channels) c.msg = msg(c.msgId);
    for (auto& l : p.levels) l.msg = msg(l.msgId);
    for (auto& o : p.opcodes) o.msg = msg(o.msgId);
    for (auto& t : p.tasks) t.msg = msg(t.msgId);
    for (auto& k : p.keywords) k.msg = msg(k.msgId);
    for (auto& e : p.events) {
        e.message = msg(e.msgId);
        e.channelName.clear(); e.levelName = StdLevel(e.level); e.opcodeName.clear(); e.taskName.clear(); e.keywordNames.clear();
        for (auto& c : p.channels) if (c.off == e.chanOff) e.channelName = c.name;
        for (auto& l : p.levels) if (l.off == e.levelOff && !l.name.empty()) e.levelName = l.name;
        for (auto& o : p.opcodes) if (o.off == e.opcodeOff) e.opcodeName = o.name;
        for (auto& t : p.tasks) if (t.off == e.taskOff) e.taskName = t.name;
        for (auto& k : p.keywords) if ((k.mask & 0x0000FFFFFFFFFFFFull) && (e.keywords & k.mask) == k.mask) e.keywordNames += (e.keywordNames.empty() ? "" : "|") + k.name;
    }
}

std::string FieldFlagsText(const Template& t, const Field& f) {
    auto nm = [&](unsigned i) { return i < t.fields.size() ? t.fields[i].name : "#" + std::to_string(i); };
    std::string s;
    auto add = [&](const std::string& x) { s += (s.empty() ? "" : " ") + x; };
    if (f.flags & 0x1) add("struct");
    if (f.flags & 0x8) add("[" + std::to_string(f.count) + "]");
    if (f.flags & 0x10) add("[count=" + nm(f.count) + "]");
    if (f.flags & 0x2) add("len " + std::to_string(f.length));
    if (f.flags & 0x4) add("len=" + nm(f.length));
    return s;
}

std::string EventSummary(const Provider& p, const Event& e) {
    (void)p; char b[96]; snprintf(b, sizeof b, "id %u v%u level %u keywords 0x%llX", e.id, e.version, e.level, (unsigned long long)e.keywords);
    std::string s = b;
    if (!e.taskName.empty()) s += " task " + e.taskName;
    if (!e.opcodeName.empty()) s += " opcode " + e.opcodeName;
    return s;
}

} // namespace etw
