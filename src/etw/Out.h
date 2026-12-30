#pragma once
// etw/Out.h -- text / JSON / CSV renderers for the `etw` verb.
#include "etw/Load.h"

namespace etw {

std::string JEsc(const std::string& s);
std::string CsvCell(const std::string& s);

struct OutOpts { bool json = false, csv = false, brief = false, sites = false; size_t limit = 0; };

void PrintSummary(const ModuleEtw& m, const OutOpts& o);                    // etw <module>
void PrintProvider(const ModuleEtw& m, int idx, const OutOpts& o);          // one manifest provider in full
void PrintTlProvider(const ModuleEtw& m, int idx, const OutOpts& o);        // one TraceLogging provider and its events
void PrintEventById(const ModuleEtw& m, const std::string& what, const OutOpts& o, bool& found);   // by id / TraceLogging name
std::string FieldList(const Provider& p, const Event& e);                    // "name:type, ..." from the event's template
std::string ModuleJson(const ModuleEtw& m, const OutOpts& o);                // the full machine-readable form
void CsvHeader();
void CsvRows(const ModuleEtw& m);                                            // one row per event (manifest and TraceLogging)

} // namespace etw
