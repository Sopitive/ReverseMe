// etw/OutJson.cpp -- helpers and the machine-readable form of a decoded module.
#include "etw/Out.h"
#include "etw/Wevt.h"

namespace etw {

std::string JEsc(const std::string& s) {
    std::string o; char b[8];
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
        else if (c < 0x20) { snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o;
}
std::string CsvCell(const std::string& s) {
    if (s.find_first_of(",\"\n\r") == std::string::npos) return s;
    std::string o = "\""; for (char c : s) { if (c == '"') o += '"'; o += c; } return o + "\"";
}

std::string FieldList(const Provider& p, const Event& e) {
    const Template* t = p.tmplAt(e.tmplOff); if (!t) return "";
    std::string s;
    for (size_t i = 0; i < t->fields.size(); ++i) { const Field& f = t->fields[i];
        s += (i ? ", " : "") + f.name + ":" + InTypeName(f.inType);
        if (f.outType && f.outType != 1 && f.outType != f.inType) s += std::string("/") + OutTypeName(f.outType);
        { std::string ft = FieldFlagsText(*t, f); if (!ft.empty()) s += " " + ft; }
        if (!f.mapName.empty()) s += " map " + f.mapName; }
    return s;
}

static std::string J(const char* k, const std::string& v) { return std::string("\"") + k + "\":\"" + JEsc(v) + "\""; }
static std::string N(const char* k, uint64_t v) { return std::string("\"") + k + "\":" + std::to_string(v); }
static std::string H(const char* k, uint64_t v) { return std::string("\"") + k + "\":\"" + Hex(v) + "\""; }

static std::string FieldsJson(const Provider& p, const Template* t) {
    std::string s = "[";
    if (t) for (size_t i = 0; i < t->fields.size(); ++i) { const Field& f = t->fields[i]; std::string mp;
        for (auto& m : p.maps) if (m.off == f.mapOff && f.mapOff) mp = m.name;
        s += (i ? "," : "") + std::string("{") + J("name", f.name) + "," + J("in", InTypeName(f.inType)) + "," + J("out", OutTypeName(f.outType)) + "," + J("map", mp) + "," +
             N("count", f.count) + "," + N("length", f.length) + "," + H("flags", f.flags) + "," + J("flags_text", FieldFlagsText(*t, f)) + "}"; }
    return s + "]";
}

static std::string ManifestJson(const ModuleEtw& m, size_t pi, const OutOpts& o) {
    const Provider& p = m.providers[pi]; std::string s = "{" + J("guid", p.guid) + "," + J("name", p.name) + "," + H("message_id", p.msgId) + ",";
    s += "\"channels\":["; for (size_t i = 0; i < p.channels.size(); ++i) { auto& c = p.channels[i];
        s += (i ? "," : "") + std::string("{") + J("name", c.name) + "," + N("value", c.value) + "," + H("flags", c.flags) + "," + J("message", c.msg) + "}"; }
    s += "],\"levels\":["; for (size_t i = 0; i < p.levels.size(); ++i) { auto& c = p.levels[i];
        s += (i ? "," : "") + std::string("{") + J("name", c.name) + "," + N("value", c.value) + "," + J("message", c.msg) + "}"; }
    s += "],\"keywords\":["; for (size_t i = 0; i < p.keywords.size(); ++i) { auto& c = p.keywords[i];
        s += (i ? "," : "") + std::string("{") + J("name", c.name) + "," + H("mask", c.mask) + "," + J("message", c.msg) + "}"; }
    s += "],\"tasks\":["; for (size_t i = 0; i < p.tasks.size(); ++i) { auto& c = p.tasks[i];
        s += (i ? "," : "") + std::string("{") + J("name", c.name) + "," + N("value", c.value) + "," + J("mui_guid", c.mui) + "," + J("message", c.msg) + "}"; }
    s += "],\"opcodes\":["; for (size_t i = 0; i < p.opcodes.size(); ++i) { auto& c = p.opcodes[i];
        s += (i ? "," : "") + std::string("{") + J("name", c.name) + "," + N("opcode", c.opcode) + "," + N("task", c.task) + "," + J("message", c.msg) + "}"; }
    s += "],\"maps\":["; for (size_t i = 0; i < p.maps.size(); ++i) { auto& c = p.maps[i];
        s += (i ? "," : "") + std::string("{") + J("name", c.name) + "," + J("kind", c.bitmap ? "bitmap" : "valuemap") + ",\"entries\":[";
        for (size_t k = 0; k < c.entries.size(); ++k) { auto it = m.msgs.find(c.entries[k].msgId);
            s += (k ? "," : "") + std::string("{") + N("value", c.entries[k].value) + "," + J("text", it == m.msgs.end() ? "" : it->second) + "}"; }
        s += "]}"; }
    s += "],\"events\":[";
    if (!o.brief) for (size_t i = 0; i < p.events.size(); ++i) { const Event& e = p.events[i];
        s += (i ? "," : "") + std::string("{") + N("id", e.id) + "," + N("version", e.version) + "," + N("channel", e.channel) + "," + J("channel_name", e.channelName) + "," +
             N("level", e.level) + "," + J("level_name", e.levelName) + "," + N("opcode", e.opcode) + "," + J("opcode_name", e.opcodeName) + "," + N("task", e.task) + "," +
             J("task_name", e.taskName) + "," + H("keywords", e.keywords) + "," + J("keyword_names", e.keywordNames) + "," + H("message_id", e.msgId) + "," + J("message", e.message);
        const Template* t = p.tmplAt(e.tmplOff); s += "," + J("template", t ? t->guid : "") + ",\"fields\":" + FieldsJson(p, t);
        s += ",\"sites\":["; bool first = true;
        for (auto& st : m.msites) if (st.provider == (int)pi && st.event == (int)i) { s += (first ? "" : ",") + std::string("{") + H("function", st.fn) + "," + H("insn", st.insn) + ",\"calls_write\":" + (st.callsWrite ? "true" : "false") + "}"; first = false; }
        s += "]}"; }
    s += "],"; s += N("event_count", p.events.size()) + ",\"registered_by\":[";
    bool first = true; for (auto& r : m.mregs) if (r.provider == (int)pi) { s += (first ? "" : ",") + std::string("\"") + Hex(r.fn) + "\""; first = false; }
    return s + "]}";
}

static std::string TlJson(const ModuleEtw& m, const OutOpts& o) {
    std::string s = "{\"providers\":[";
    for (size_t i = 0; i < m.tl.providers.size(); ++i) { auto& p = m.tl.providers[i];
        s += (i ? "," : "") + std::string("{") + J("name", p.name) + "," + J("guid", p.guid) + "," + J("group", p.group) + "," + H("rva", p.rva) + ",\"handles\":[";
        for (size_t k = 0; k < p.handles.size(); ++k) s += (k ? "," : "") + std::string("\"") + Hex(p.handles[k]) + "\"";
        s += "],\"register\":["; for (size_t k = 0; k < p.registerFns.size(); ++k) s += (k ? "," : "") + std::string("\"") + Hex(p.registerFns[k]) + "\"";
        s += "]}"; }
    s += "],\"events\":[";
    if (!o.brief) for (size_t i = 0; i < m.tl.events.size(); ++i) { auto& e = m.tl.events[i];
        s += (i ? "," : "") + std::string("{") + J("name", e.name) + "," + J("provider", e.provider >= 0 ? m.tl.providers[e.provider].name : "") + "," + N("level", e.level) + "," +
             N("channel", e.channel) + "," + N("opcode", e.opcode) + "," + H("keyword", e.keyword) + "," + H("tag", e.tag) + "," + H("rva", e.rva) + ",\"fields\":[";
        for (size_t k = 0; k < e.fields.size(); ++k) { auto& f = e.fields[k];
            s += (k ? "," : "") + std::string("{") + J("name", f.name) + "," + J("in", TlInName(f.inType)) + "," + J("out", f.hasOut ? TlOutName(f.outType) : "") + "," + N("count", f.count) + "," + N("struct_fields", f.structFields) + "}"; }
        s += "],\"sites\":["; for (size_t k = 0; k < e.sites.size(); ++k)
            s += (k ? "," : "") + std::string("{") + H("function", e.sites[k].fn) + "," + H("insn", e.sites[k].insn) + ",\"calls_write\":" + (e.sites[k].callsWrite ? "true" : "false") + "}";
        s += "]}"; }
    return s + "]," + N("event_count", m.tl.events.size()) + "}";
}

std::string ModuleJson(const ModuleEtw& m, const OutOpts& o) {
    std::string s = "{" + J("module", m.module) + "," + J("messages", m.msgSource) + ",\"manifest_providers\":[";
    for (size_t i = 0; i < m.providers.size(); ++i) s += (i ? "," : "") + ManifestJson(m, i, o);
    s += "],\"tracelogging\":" + TlJson(m, o) + ",\"notes\":[";
    for (size_t i = 0; i < m.notes.size(); ++i) s += (i ? "," : "") + std::string("\"") + JEsc(m.notes[i]) + "\"";
    return s + "]}";
}

} // namespace etw
