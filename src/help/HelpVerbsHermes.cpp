// HelpVerbsHermes.cpp -- help entry (category: winapp): hermes.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsHermes(std::vector<VerbDoc>& v) {
    v.push_back({"hermes", "", "winapp",
        "Hermes bytecode (React Native) bundles: strings, functions, modules, disassembly, endpoints, pseudo-JS",
        "reverseme hermes <bundle | --win DIR> info [--json]\n"
        "reverseme hermes <bundle | --win DIR> strings [--match RE] [--kind identifier|string] [--refs] [--full] [--limit N] [--json]\n"
        "reverseme hermes <bundle | --win DIR> funcs [--match RE] [--module ID] [--min-size N] [--limit N] [--json]\n"
        "reverseme hermes <bundle | --win DIR> dis <function id | name> [--json]\n"
        "reverseme hermes <bundle | --win DIR> decomp <function id | name> [--json]\n"
        "reverseme hermes <bundle | --win DIR> xref <string-regex> [--max-refs N] [--limit N] [--no-context] [--json]\n"
        "reverseme hermes <bundle | --win DIR> modules [<module id>] [--match RE] [--limit N] [--json]\n"
        "reverseme hermes <bundle | --win DIR> urls [--hosts] [--match RE] [--limit N] [--json]\n",
        "<bundle>         a Hermes bytecode file (React Native for Windows: Bundle/index.bundle; magic c6 1f bc 03)\n"
        "--win DIR        instead of a path: the mounted Windows volume (or its WindowsApps folder); the newest\n"
        "                 Microsoft.GamingApp_*/Bundle/index.bundle under it is used (read-only, never written)\n"
        "<function>       a function id (12345 or fn12345) or an exact function name that is unique in the bundle\n"
        "<string-regex>   an ECMAScript regular expression, case-insensitive, matched against whole string contents\n",
        "--json              machine-readable output (lists are top-level arrays; info/dis/decomp are objects)\n"
        "--match RE          strings/urls: keep strings matching RE;  funcs: keep functions whose name matches;\n"
        "                    modules: match the export-name hint or the factory's name\n"
        "--kind K            strings: identifier (property names) or string (everything else)\n"
        "--refs              strings: list the functions that load each string\n"
        "--full              strings: do not shorten long strings (default: 160 characters)\n"
        "--module ID         funcs: only the functions that belong to Metro module ID\n"
        "--min-size N        funcs: only functions with at least N bytecode bytes\n"
        "--max-refs N        xref: functions listed per string (default 8)\n"
        "--no-context        xref: skip the pseudo-JS statement shown under each reference (faster)\n"
        "--hosts             urls: one line per host, no individual URLs\n"
        "--limit N           stop after N rows\n",
        "Reads Hermes bytecode (HBC) version 96 from the public file-format description: header, function table, string\n"
        "table with exact boundaries (identifier or plain string, UTF-8 or UTF-16, overflow entries), literal buffers,\n"
        "regexps, the CommonJS table (empty in Metro bundles) and the debug-info section (usually stripped). Any other\n"
        "version stops with 'unsupported version N'. The file is read with plain I/O and parsed in well under a second.\n"
        "Metro bundles define their modules as __d(factory, id, [dependencies]) calls in the global function; `modules`\n"
        "recovers that table (module id, factory, dependency ids in dependencyMap order, dependents, the names the\n"
        "factory exports) and every function is attributed to the module that creates it. `strings` fixes the glued-URL\n"
        "problem of the raw character blob: each string is cut at its own boundaries, and --refs / `xref` say which\n"
        "functions load it. `urls` lists every http(s) URL, bare host name and path template, grouped by host, with the\n"
        "functions and modules that use them. `dis` prints the bytecode with operands resolved (strings, function ids,\n"
        "literal arrays and objects, jump targets). `decomp` is a LEVEL 1 pseudo-JS pass, BEST EFFORT and labelled so:\n"
        "registers become variables or are folded into expressions, property reads, calls and object literals read as\n"
        "JavaScript, Metro require(dependencyMap[k]) calls are annotated with the module id, if/else and loops are rebuilt\n"
        "only where the jumps nest cleanly and everything else stays as labelled gotos; exception handlers are comments.\n"
        "It is meant for reading request-building code (URL concatenation, header names, token use), not for\n"
        "recompiling. Offline analysis only: nothing is executed and nothing is written next to the bundle. SQL:\n"
        "`db --hermes <bundle>` (tables hermes_*). MCP: the `hermes` tool. Details: docs/HERMES.md.\n"
        "Exit codes: 0 ok, 2 usage, 3 unreadable or unsupported bundle.\n",
        "info: version, counts, module table size, debug-info and segment state. strings: id, kind, text (escaped). funcs: id,\n"
        "  name, file offset, size, parameters, frame size, flags, module. dis: offset and resolved instruction. decomp:\n"
        "  header, pseudo statements. xref/urls/modules: as described above; --json adds ids for scripting.\n",
        "reverseme hermes index.bundle info\n"
        "    header, counts and the Metro module count\n"
        "reverseme hermes --win /mnt/win/Windows urls --hosts\n"
        "    every host the Xbox app can talk to, with how many strings and functions use it\n"
        "reverseme hermes index.bundle xref 'sisu\\.xboxlive'\n"
        "    which function loads the string, in which module, and the statement around it\n"
        "reverseme hermes index.bundle decomp 4123\n"
        "    pseudo-JS of function 4123 (best effort)\n"
        "reverseme hermes index.bundle modules 1659\n"
        "    one module: its factory, its dependencies and the modules that depend on it\n",
        "appx inventory rpc sql",
        "all"});
}

} // namespace rmhelp
