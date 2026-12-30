// etw/OutCsv.cpp -- one CSV row per event (manifest and TraceLogging), for `etw scan --csv`.
#include "etw/Out.h"
#include <cstdio>

namespace etw {

void CsvHeader() {
    printf("module,kind,provider,provider_guid,event,event_id,version,level,keywords,channel,task,opcode,message,fields,emitters\n");
}

static void Row(const std::vector<std::string>& c) {
    for (size_t i = 0; i < c.size(); ++i) printf("%s%s", i ? "," : "", CsvCell(c[i]).c_str());
    printf("\n");
}

void CsvRows(const ModuleEtw& m) {
    for (size_t pi = 0; pi < m.providers.size(); ++pi) { const Provider& p = m.providers[pi];
        for (size_t i = 0; i < p.events.size(); ++i) { const Event& e = p.events[i]; std::string em;
            for (auto& s : m.msites) if (s.provider == (int)pi && s.event == (int)i) em += (em.empty() ? "" : ";") + Hex(s.fn);
            Row({ m.module, "manifest", p.name, p.guid, "", std::to_string(e.id), std::to_string(e.version), std::to_string(e.level), Hex(e.keywords),
                  std::to_string(e.channel), e.taskName.empty() ? std::to_string(e.task) : e.taskName, e.opcodeName.empty() ? std::to_string(e.opcode) : e.opcodeName,
                  e.message, FieldList(p, e), em }); } }
    for (auto& e : m.tl.events) { std::string fl, em;
        for (size_t k = 0; k < e.fields.size(); ++k) fl += (k ? ", " : "") + FieldText(e.fields[k]);
        for (auto& s : e.sites) em += (em.empty() ? "" : ";") + Hex(s.fn);
        const TlProvider* p = e.provider >= 0 ? &m.tl.providers[e.provider] : nullptr;
        Row({ m.module, "tracelogging", p ? p->name : "", p ? p->guid : "", e.name, "", "", std::to_string(e.level), Hex(e.keyword), std::to_string(e.channel), "",
              std::to_string(e.opcode), "", fl, em }); }
}

} // namespace etw
