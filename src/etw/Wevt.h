#pragma once
// etw/Wevt.h -- WEVT_TEMPLATE (CRIM) manifest decoder and MESSAGETABLE reader.
#include "etw/Model.h"

namespace etw {

// Decode one WEVT_TEMPLATE resource. A damaged element ends its own list; `err` is set (and false returned) only when the
// CRIM header itself is unusable. Providers get `source` = the argument of the same name.
bool ParseWevt(const uint8_t* d, size_t n, const std::string& source, std::vector<Provider>& out, std::string& err);

// MESSAGETABLE resource data (MESSAGE_RESOURCE_DATA) -> id -> UTF-8 text (trailing CR/LF trimmed).
bool ParseMessageTable(const uint8_t* d, size_t n, MessageMap& out);

// Fill the msg / name-resolved fields of every element from `m` (an id with no text stays empty). Safe to call twice.
void ResolveMessages(Provider& p, const MessageMap& m);

// The length / count rules of a template field in words: "struct", "[6]", "[count=NumPackages]", "len 16", "len=Prop_Length".
std::string FieldFlagsText(const Template& t, const Field& f);

// A readable one-line summary of an event: "id 3 v0 level Informational keyword 0x8000... task X opcode Y".
std::string EventSummary(const Provider& p, const Event& e);

} // namespace etw
