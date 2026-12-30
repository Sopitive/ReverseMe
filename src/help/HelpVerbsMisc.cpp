// HelpVerbsMisc.cpp -- help entries: help, howto, apropos, docs, version.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsMisc(std::vector<VerbDoc>& v) {
    v.push_back({"help", "--help -h", "misc",
        "all verbs, or the full reference of one verb, topic or recipe",
        "reverseme help\n"
        "reverseme help <verb>\n"
        "reverseme help <topic>\n"
        "reverseme help topics | recipes | search <words>\n"
        "reverseme help --markdown | --man | --list | --selfcheck\n",
        "<verb>     a verb or alias; prints the same entry as `reverseme <verb> --help`\n"
        "<topic>    a concept topic (see `reverseme help topics`), e.g. addresses, names\n"
        "<recipe>   a recipe id (see `reverseme howto`)\n"
        "<category> a category id (decompile, xrefs, data, live, ...): its verbs only\n",
        "--markdown    the whole reference as Markdown (docs/COMMANDS.md is made with this)\n"
        "--man         the whole reference as a roff man page (reverseme.1)\n"
        "--list        one line per accepted spelling: spelling, verb, category (tab-separated)\n"
        "--selfcheck   check the help against the code: every verb the dispatcher accepts has\n"
        "              an entry and vice versa, every example names a real verb, every\n"
        "              environment variable the code reads is documented. Exit 1 on failure.\n",
        "Help never opens a binary, the store or a cache, so it works anywhere, instantly.\n"
        "A word that is not a verb, topic or recipe prints close matches (\"did you mean\") and the\n"
        "help entries that mention it.\n",
        "`help` alone prints one line per verb, grouped by category: the verb, then what it does.\n"
        "`help <verb>` prints a man-page style entry: NAME (with aliases, category, platforms),\n"
        "SYNOPSIS (each line is one way to call it; <x> = required, [x] = optional, a|b = one of),\n"
        "ARGUMENTS, OPTIONS (defaults in parentheses), DESCRIPTION, OUTPUT (how to read the\n"
        "result), EXAMPLES and SEE ALSO.\n",
        "reverseme help\n"
        "reverseme help callers\n"
        "    the full entry for `callers` (same as: reverseme callers --help)\n"
        "reverseme help addresses\n"
        "    how to write <module>, <fn> and <addr>\n"
        "reverseme help xrefs\n"
        "    only the verbs of the \"Xrefs & call graph\" category\n"
        "reverseme help --markdown > COMMANDS.md\n",
        "howto apropos docs topic:start",
        "all"});

    v.push_back({"howto", "", "misc",
        "step-by-step recipes for common questions",
        "reverseme howto\n"
        "reverseme howto <recipe>\n"
        "reverseme howto <words>\n",
        "<recipe>   a recipe id from the list, e.g. find-by-string\n"
        "<words>    any words; the recipes are searched and the best match is shown\n",
        "",
        "Each recipe is a short sequence of real commands for one task, with what to look for in\n"
        "each command's output and where to go next. Every recipe was run against real binaries.\n"
        "When the words match one recipe clearly, it is printed; otherwise the matching recipes\n"
        "are listed, best first.\n",
        "`howto` alone: one line per recipe (id, then the task). `howto <id>`: numbered steps. Lines\n"
        "starting with `reverseme` are commands to run; replace mylib.dll and the names with yours.\n",
        "reverseme howto\n"
        "reverseme howto find-by-string\n"
        "reverseme howto who writes a field\n"
        "    searches the recipes for those words\n",
        "help apropos topic:start",
        "all"});

    v.push_back({"apropos", "", "misc",
        "search all help text: verbs, options, topics, recipes",
        "reverseme apropos <word> [word...]\n"
        "reverseme help search <word> [word...]\n",
        "<word>     words to look for (case-insensitive; a word also matches longer words that\n"
        "           start with it: vtable finds vtables)\n",
        "",
        "Offline ranked search over all help text. Every word must appear in an entry for it to be\n"
        "listed (if nothing matches every word, entries matching any word are listed). Matches in a\n"
        "verb name or title rank above matches in a description.\n",
        "Two lines per match, best first (at most 20):\n"
        "  <kind> <id>   <summary>\n"
        "           -> the command that prints it\n"
        "<kind> is verb, howto (a recipe), topic (a concept) or env (an environment variable).\n"
        "Exit status 1 when nothing matches.\n",
        "reverseme apropos vtable\n"
        "reverseme apropos struct field write\n"
        "reverseme apropos json\n"
        "    which verbs take --json, and the output topic\n",
        "help howto",
        "all"});

    v.push_back({"docs", "", "misc",
        "list or read the user guides compiled into this binary",
        "reverseme docs\n"
        "reverseme docs <name> [--no-pager]\n",
        "<name>     a guide from the list: usage, live, platforms, or commands (the generated\n"
        "           command reference, = help --markdown). `.md` may be added.\n",
        "--no-pager, -P   print plain text even on a terminal\n",
        "The guides shipped with the release (docs/*.md) are compiled into the binary, so they are\n"
        "there even when the files are not. On a terminal the text goes through $PAGER (default\n"
        "`less -R`; q quits); piped or redirected it is printed plain.\n",
        "Markdown text: `#` lines are headings, `|` lines are tables, ``` fences mark example\n"
        "commands and their output.\n",
        "reverseme docs\n"
        "reverseme docs usage\n"
        "reverseme docs live --no-pager > LIVE.md\n",
        "help topic:start",
        "all"});

    v.push_back({"version", "--version", "misc",
        "print the version, git revision, build date and platform",
        "reverseme version\n"
        "reverseme --version\n",
        "", "", "Prints one line and exits 0.\n",
        "reverseme <version> (git <revision>, <date>) <platform>-x64\n"
        "A revision ending in -dirty was built from uncommitted sources.\n",
        "reverseme --version\n"
        "    reverseme 0.2.1 (git b1bac09b43, 2026-10-11) linux-x64\n",
        "help",
        "all"});
}

} // namespace rmhelp
