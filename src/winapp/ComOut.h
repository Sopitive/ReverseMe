#pragma once
// winapp/ComOut.h -- text and JSON renderers for the `com` verb.
#include "winapp/ComDb.h"
#include "winapp/WaJson.h"

namespace wa {
struct ComOpts { bool json = false, sd = false, link = false, ifaces = false; size_t limit = 25; };
void TextClass(const ComDb& db, const ComClass& c, const ComOpts& o);
void TextApp(const ComApp& a, const ComOpts& o);
void TextIface(const ComDb& db, const ComIface& f, const ComOpts& o);
void TextTypeLib(const ComTypeLib& t);
void JsonClass(W& w, const ComClass& c, const ComDb& db, bool sd);
void JsonApp(W& w, const ComApp& a, bool sd);
void JsonIface(W& w, const ComIface& f);
void JsonTypeLib(W& w, const ComTypeLib& t);
std::string ServerFacts(const std::string& host);        // "  10.0.22621.5415  Xbox Live Auth Manager" or ""
}
