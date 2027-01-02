// Help for `team` and `team-server` (src/TeamVerb.h, src/team).
#include "HelpData.h"

#ifndef RMH_DLL_OPT
#define RMH_DLL_OPT \
    "--dll <path>    analyse this file under the module name. WARNING: also records the path\n" \
    "                in .reverseme/dllpaths.txt, replacing what that module name means for\n" \
    "                later runs\n"
#endif

namespace rmhelp {

void AddVerbsTeam(std::vector<VerbDoc>& v) {
    v.push_back({"localname", "", "names",
        "rename a local variable or argument in the decompiled C of one function",
        "reverseme localname <module> <fn> <vN|aN> <name> [--dll <path>]\n"
        "reverseme localname <module> <fn> <vN|aN> --unset [--dll <path>]\n",
        "<fn>      function name or address\n"
        "<vN|aN>   the variable as `func` prints it: its automatic name, or the name you gave it before\n"
        "<name>    the new name\n",
        "--unset      go back to the automatic name\n"
        "--dll <path> the module's file, when it is not registered yet\n",
        "The name is stored with your types for this build and shown by `func` and the desktop app.\n",
        "One line: the function, the variable and its new name.\n",
        "reverseme localname mylib.dll parse_header v3 length\n"
        "reverseme localname mylib.dll parse_header v3 --unset\n",
        "names types func",
        "all"});
    v.push_back({"whichvt", "", "names",
        "which class and vtable slot a function belongs to",
        "reverseme whichvt <module> <fn|rva> [--dll <path>] [--no-infer] [--json]\n",
        "<fn|rva>  function name or address\n",
        "--no-infer   use RTTI and stored classes only, not classes inferred from constructors\n"
        "--dll <path> the module's file, when it is not registered yet\n"
        "--json       target, class, role, slot, vtables\n",
        "The other direction of `class`, which lists the functions of a class. Exit code 1 when no known class\n"
        "has the function; `reach` then shows tables that hold its address.\n",
        "The class, the function's role in it, the slot and the class's vtables.\n",
        "reverseme whichvt mylib.dll 0x180012340\n",
        "class classes reach",
        "all"});
    v.push_back({"live-server", "", "live",
        "serve a debugging session to reverseme-live over stdin and stdout",
        "reverseme live-server\n"
        "reverseme live-server --self-test\n",
        "",
        "--self-test  check the protocol code and exit\n",
        "The desktop debugger starts this itself; you rarely run it by hand. Requests and replies are JSON.\n"
        "Every step of the debugged thread is recorded: rec_back goes back (into, over, out, run, to, leave,\n"
        "begin), rec_goto shows a moment, rec_start records on its own (until: return), rec_list lists the\n"
        "steps, rec_origin says which instructions a register or memory got its value through, rec_entry what the\n"
        "current function was called with.\n"
        "ptr_scan looks for pointer paths (module+off -> +a -> +b) to an address, ptr_rescan keeps those that lead\n"
        "to an address of a later run; ptr_status, ptr_results, ptr_cancel, ptr_clear, ptr_save, ptr_load. The\n"
        "program is never paused; a limit that ended the search is in the notes of ptr_status.\n"
        "struct_view reads an address as a type of the module's user types (see types), or raw; struct_types,\n"
        "struct_at, struct_edit and struct_apply list, find, change and apply those types.\n",
        "Replies and events on stdout, messages on stderr.\n",
        "reverseme live-server --self-test\n",
        "attach status",
        "Linux, Windows"});
    v.push_back({"team", "", "names",
        "share names, comments and number formats with your team through a self-hosted team-server",
        "reverseme team connect --server http://HOST:PORT --user NAME --token rmt_...\n"
        "reverseme team status [--json]\n"
        "reverseme team <module> sync [--json]\n"
        "reverseme team <module> who [--json]\n"
        "reverseme team <module> log [--rva ADDR] [--limit N] [--json]\n",
        "connect    remember the team server and your token (from its administrator)\n"
        "status     whether the server answers, and your role there\n"
        "sync       send what you changed in <module>'s store, receive everyone else's\n"
        "who        members who used <module> on the server in the last 10 minutes\n"
        "log        the latest changes to <module> with author and time; --rva: one address only\n",
        "--json     machine-readable output\n"
        RMH_DLL_OPT,
        "The team server keeps one log per binary (keyed by the first 16 hex digits of its SHA-256) of the\n"
        "store's per-binary lines: names, tags and notes, comments, number formats. A sync sends the lines\n"
        "this computer added since the last sync and receives the rest, then writes each store file in\n"
        "the server's order, so the same name wins for every member. Viewers receive but cannot send.\n"
        "Nothing about the binary itself is sent, only the store lines. The GUI's Team menu runs the same sync on a timer.\n",
        "sync: `// team sync <module>: sent N, received M (from alice 3, bob 1); K store file(s) updated`.\n",
        "reverseme team connect --server http://re-team.corp:7778 --user alice --token rmt_0123abcd...\n"
        "reverseme team mylib.dll sync\n"
        "reverseme team mylib.dll log --rva 0x180012345\n",
        "team-server pool",
        "all"});

    v.push_back({"team-server", "", "names",
        "run the self-hosted team server that members' `team sync` shares a store through",
        "reverseme team-server [--data DIR] [--listen HOST:PORT] [--status-page]\n"
        "reverseme team-server [--data DIR] add-user NAME [--role admin|editor|viewer]\n"
        "reverseme team-server [--data DIR] remove-user NAME\n"
        "reverseme team-server [--data DIR] list-users\n",
        "add-user     create a member and print their token once (only its hash is kept)\n"
        "remove-user  revoke a member\n"
        "list-users   members and roles\n",
        "--data DIR      server state (default ~/.config/reverseme/team-server)\n"
        "--listen H:P    where to serve (default 0.0.0.0:7778)\n"
        "--status-page   serve GET / : modules, record counts and contributors (off by default)\n",
        "Runs on your own network: the team's analysis never leaves it. Per binary it keeps an\n"
        "append-only log (projects/<sha16>/log.jsonl) of every store line with author and time, so\n"
        "`team log` shows who changed what; audit.csv records every push. Plain HTTP: put it behind a TLS\n"
        "reverse proxy for use outside a trusted network.\n",
        "Three lines on stderr: members and data dir, the address members connect to, the TLS note.\n",
        "reverseme team-server add-user alice --role admin\n"
        "reverseme team-server --listen 0.0.0.0:7778\n",
        "team pool",
        "all"});
}

}  // namespace rmhelp
