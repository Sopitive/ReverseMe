#pragma once
// etw/Model.h -- the decoded form of an ETW provider manifest (WEVT_TEMPLATE) and of TraceLogging metadata (docs/ETW.md).
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace etw {

struct Chan    { uint32_t off = 0, flags = 0, value = 0, msgId = 0; std::string name, msg; };
struct Level   { uint32_t off = 0, value = 0, msgId = 0; std::string name, msg; };
struct Opcode  { uint32_t off = 0, value = 0, msgId = 0; std::string name, msg; uint16_t opcode = 0, task = 0; };
struct Task    { uint32_t off = 0, value = 0, msgId = 0; std::string name, msg, mui; };
struct Keyword { uint32_t off = 0, msgId = 0; uint64_t mask = 0; std::string name, msg; };
struct MapEntry { uint32_t value = 0, msgId = 0; std::string text; };
struct Map     { uint32_t off = 0, msgId = 0; bool bitmap = false; std::string name; std::vector<MapEntry> entries; };

struct Field {
    std::string name, mapName;
    uint8_t inType = 0, outType = 0;
    uint32_t flags = 0, mapOff = 0;
    uint16_t count = 0, length = 0;          // fixed element count / byte length (0 = from the data or from another field)
};
struct Template { uint32_t off = 0; std::string guid; std::vector<Field> fields; };

struct Event {
    uint16_t id = 0; uint8_t version = 0, channel = 0, level = 0, opcode = 0; uint16_t task = 0; uint64_t keywords = 0;
    uint32_t msgId = 0, tmplOff = 0, opcodeOff = 0, levelOff = 0, taskOff = 0, keywordOff = 0, flags = 0, chanOff = 0;
    std::string message, channelName, levelName, opcodeName, taskName, keywordNames;
};

struct Provider {
    std::string guid, name, source;           // source: the file the manifest came from
    uint32_t off = 0, msgId = 0;
    std::vector<Chan> channels; std::vector<Level> levels; std::vector<Opcode> opcodes; std::vector<Task> tasks;
    std::vector<Keyword> keywords; std::vector<Map> maps; std::vector<Template> templates; std::vector<Event> events;
    const Template* tmplAt(uint32_t o) const { for (auto& t : templates) if (t.off == o) return &t; return nullptr; }
};

// Message strings of a MESSAGETABLE (id -> text), from the module itself and/or its .mui.
using MessageMap = std::map<uint32_t, std::string>;

const char* InTypeName(uint8_t t);
const char* OutTypeName(uint8_t t);
std::string Hex(uint64_t v, int w = 0);
std::string FormatGuid(const uint8_t* g);           // 16 bytes (Windows layout) -> lowercase 8-4-4-4-12

} // namespace etw
