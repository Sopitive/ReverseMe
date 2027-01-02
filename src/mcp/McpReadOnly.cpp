// McpReadOnly.cpp -- which command lines count as read-only. This is an ALLOW list: a verb, or a form of one, that is
// not named here needs --allow-write, so a verb added later is refused until someone has looked at it. What "read-only"
// means: it changes nothing but the analysis cache, starts no other program, and sends nothing off the machine.
// McpConfine.cpp enforces the same thing from the outside where the system can (Linux, Landlock).
#include "mcp/McpInternal.h"

#include <cstring>
#include <map>
#include <sstream>

namespace rmmcp {

namespace {

struct Rule {
    const char* verbs;          // these verbs ...
    int at = 0;                 // ... whose argument number `at` (1 = the first) is one of `subs`; 0 = any arguments
    const char* subs = "";
    const char* refused = "";   // options that make it write, start a program or send data
};

const Rule kRules[] = {
    // functions, code and data of a module
    { "func slice explain digest inlines emulate symeq decompilegrep callchain funcs entry addr sections strings findstr strsearch bytesearch "
      "exports resources imports callers xdiff fingerprint callargs callees calltree callpath xref table xrefdata ripxref dataxref iatxref "
      "reach diffreach guards whyreached callsites cases fieldwrite fieldread fieldio funcwrites readstatic ptrchain tls tlsslot vtable "
      "vcalls devirt rtti classes class tagdefs tags find show autotag registrations comments numfmts symbols whichvt rust il2cpp delphi go "
      "templates triage crypto yara patches ptrfeat todo relocverify index typediff import-script sql" },
    { "builddiff", 0, "", "--port" },
    { "probe", 1, "list gadgets" },
    { "types", 2, "stats list show header sigs dump facts extract applied user-header check" },
    { "names", 2, "stats list resolve audit check-refs export" },
    { "names", 1, "demangle import-map" },
    { "sigs", 1, "stats" },
    { "sigs", 2, "match" },
    { "sdk", 1, "list detect auto residual types members names classes entry" },
    { "code", 1, "search symbols refs stats" },
    { "behaves", 1, "match eval" },
    { "pool", 1, "stats" },
    { "pool", 2, "pull", "--team" },
    { "db", 0, "", "--import-bytecmp --import-semantic --import-equiv --import-emit --map" },
    // other file formats
    { "inventory reg winmd cil com appx uwp token rpc etw driver xex ppc hermes lua wasm elf pdb dwarf protobuf" },
    { "ueclasses ueclass uestructs uestruct ueenums ueenum ueglobals uestaticclass uevtable" },
    { "uesdk", 0, "", "--usmap" },
    // crashes and symbols
    { "crash dumpread symbolize" },
    { "crashreport", 0, "", "--watch --cases --notify" },
    { "symstore", 1, "list path" },
    { "help howto apropos docs version" },
};

bool InList(const char* list, const std::string& w) {
    if (w.empty()) return false;
    std::istringstream is(list); std::string t;
    while (is >> t) if (t == w) return true;
    return false;
}

} // namespace

bool ReadOnlyCommand(const std::string& verb, const std::vector<std::string>& argv, std::string& why) {
    bool known = false;
    for (const Rule& r : kRules) {
        if (!InList(r.verbs, verb)) continue;
        known = true;
        if (r.at && !(argv.size() > (size_t)r.at && InList(r.subs, argv[(size_t)r.at]))) continue;
        for (size_t i = 1; i < argv.size(); ++i)
            if (InList(r.refused, OptionName(argv[i]))) { why = "'" + verb + " " + OptionName(argv[i]) + "' does more than read"; return false; }
        return true;
    }
    why = known ? "this form of '" + verb + "' is not on the list of read-only commands"
                : "'" + verb + "' is not on the list of read-only commands";
    return false;
}

} // namespace rmmcp
