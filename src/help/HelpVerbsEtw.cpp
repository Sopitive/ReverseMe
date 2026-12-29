// HelpVerbsEtw.cpp -- help entry (category: winapp): etw.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsEtw(std::vector<VerbDoc>& v) {
    v.push_back({"etw", "", "winapp",
        "ETW provider manifests (WEVT_TEMPLATE) and TraceLogging metadata of a binary, with the functions that register and emit",
        "reverseme etw <module|file> [<provider|event>] [--json | --csv] [--brief] [--manifest | --tracelogging] [--no-sites] [--messages FILE] [--limit N]\n"
        "reverseme etw <module|file> --names [--apply [--dry-run]]\n"
        "reverseme etw scan <dir|glob>... [-r] [--providers | --events] [--match S] [--manifest | --tracelogging] [--sites] [--json | --csv]\n",
        "<module|file>    a module name (searched like the other verbs: REVERSEME_DLL_ROOTS) or the path of a PE file; a file with a '/'\n"
        "                 in its name is opened as given and nothing is recorded\n"
        "<provider|event> a provider (name substring or GUID prefix), an event id (number), or part of a TraceLogging event name\n"
        "scan             summarise many binaries at once (a directory, or patterns with * and ? in any path component)\n",
        "--json, --csv       machine-readable output (csv: one row per event, manifest and TraceLogging)\n"
        "--brief             providers only, no event lists\n"
        "--manifest          only WEVT_TEMPLATE manifests;  --tracelogging  only TraceLogging metadata\n"
        "--no-sites          skip the call-site scan (faster on big modules)\n"
        "--messages FILE     read message strings from this PE's MESSAGETABLE instead of the .mui next to the module\n"
        "--names             list the name / note proposals for the registering and emitting functions;  --apply writes them\n"
        "                    to the annotation store as by=etw (an existing name always wins);  --dry-run counts only\n"
        "scan:  -r descend;  --providers / --events list them under each module;  --match S keeps modules / providers\n"
        "       containing S;  --sites also link TraceLogging events to functions;  --jobs N threads\n",
        "A manifest compiler (mc.exe) embeds a binary form of the provider manifest in the WEVT_TEMPLATE resource: providers,\n"
        "channels, levels, keywords, tasks, opcodes, events (id, version, level, keyword, task, opcode, message id), templates\n"
        "(field names, TDH in/out types, array and length rules) and value / bit maps. The reader decodes it, resolves message\n"
        "ids from the module's MESSAGETABLE or its en-US .mui, and finds the code that uses it: a lea of the provider GUID in a\n"
        "function that calls EventRegister is a registration, a lea of an event's EVENT_DESCRIPTOR is a write site.\n"
        "TraceLogging providers carry no resource: the module has an \"ETW0\" header followed by self-describing blobs (provider\n"
        "name + GUID + group trait; event name, level, keyword, tags, fields with types). Code reaches an event through a\n"
        "RIP-relative lea of its blob and a provider through its handle structure, so each event gets the functions (RVAs) that\n"
        "emit it and each provider the functions that register it. --names turns that into annotations: a function that emits\n"
        "exactly one event, calls an EventWrite import itself and is under 1 KiB is named Etw_<Event> (manifest: Etw_<Provider>_<id>);\n"
        "every other emitter gets a note and the tags etw / etw-emit. SQL: `db <m> --etw` (tables etw_providers, etw_events,\n"
        "etw_fields, etw_sites). MCP: the `etw` tool. Details: docs/ETW.md. Exit codes: 0 ok, 2 usage, 3 unreadable / not found.\n",
        "text: a summary line per provider, or the full provider (channels, levels, keywords, tasks, opcodes, maps, one event per\n"
        "  line with its message and fields). --json: {module, messages, manifest_providers[], tracelogging{providers, events}, notes[]}.\n",
        "reverseme etw wininet.dll\n"
        "    which providers the module defines and how many events each has\n"
        "reverseme etw gamingservices.dll Microsoft-Windows-Xbox --json\n"
        "    one provider with every event, message and field\n"
        "reverseme etw scan 'C:/Windows/System32' --providers --match Token\n"
        "    every binary under System32 that defines a provider whose name contains Token\n"
        "reverseme etw tokenbroker.dll --names --apply\n"
        "    name the thin event-emitting functions and annotate the rest\n",
        "driver resources inventory sql",
        "all"});
}

} // namespace rmhelp
