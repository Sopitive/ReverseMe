// HelpCode.cpp -- help entries for the code index (`reverseme code ...`) and the `ask` topics/recipes
// (category: query). The questions themselves come from ask/AskQuestions.h, the one reviewable file.
#include "help/HelpData.h"
#include "ask/AskQuestions.h"
#include "code/CodeDoc.h"

namespace rmhelp {

void AddVerbsCode(std::vector<VerbDoc>& v) {
    v.push_back({"code", "", "query",
        "full-text and symbol search over your source and the decompiled functions",
        "reverseme code index <dir|file>... [--lang c,cpp,...] [--exclude GLOB] [--no-refs] [--prune]\n"
        "reverseme code index --decompiled <module|emit-dir> [--types] [--jobs N] [--refresh]\n"
        "reverseme code search \"<fts query>\" [--in source|decompiled|all] [--lang L] [--module M] [--context N] [--limit N] [--json]\n"
        "reverseme code symbols <pattern> [--kind K] [--scope S] [--lang L] [--exact] [--in ...] [--json]\n"
        "reverseme code refs <name> [--lang L] [--in ...] [--limit N] [--json]\n"
        "reverseme code stats [--json]\n",
        "<dir|file>...     what to index: source trees (honouring .gitignore) or single files\n"
        "<fts query>       SQLite FTS5 syntax: words, \"phrases\", AND / OR / NOT, NEAR(a b, 10), prefix*, path:foo\n"
        "<pattern>         a symbol name: substring (case-insensitive), * and ? wildcards, or --exact\n",
        "--decompiled X    also index the decompiled C of a module: X = a module name (decompiles it once into the\n"
        "                  cache with decompile-all --resume, then ingests it) or an existing decompile-all tree\n"
        "--lang L[,L]      only these languages (c cpp csharp java rust go js ts python shell md cmake ...)\n"
        "--exclude GLOB    skip matching paths (repeatable; matched against the path below the root and the name)\n"
        "--no-ignore       do not read .gitignore files\n"
        "--all-text        index files of unknown extensions too (as language `text`)\n"
        "--no-refs         do not record identifier references (smaller; `code refs` then finds nothing)\n"
        "--prune           also drop rows of files this run did not see (after changing --lang / --exclude)\n"
        "--max-files N     hard cap on files per run (default 200000);  --max-bytes N  skip larger files (2 MiB)\n"
        "--in WHERE        search: source, decompiled or all (default all)\n"
        "--module M        search / symbols: only decompiled functions of this module\n"
        "--context N       search: print the matching lines with N lines of context instead of the snippet\n"
        "--literal         search: treat the query as plain words (an AND of quoted words)\n"
        "--limit N         results (default 20)\n"
        "--code-db FILE    use this index file (default <cache>/code.sqlite, or $REVERSEME_CODE_DB)\n"
        "--json, --quiet\n",
        "Builds and queries ONE SQLite file, <cache>/code.sqlite, with FTS5 full-text indexes. It is separate from the\n"
        "per-module databases because source belongs to no binary and a module database is rebuilt whenever its\n"
        "analysis changes. `reverseme sql <module>` attaches it read-only as schema `code`, so one query can join\n"
        "the binary's functions, xrefs and strings with your source and with the decompiled text.\n"
        "\n"
        "Indexing is incremental: a file whose size and mtime are unchanged is skipped, one whose sha256 is\n"
        "unchanged is only touched, a changed one is re-indexed and a deleted one dropped. Binary files, files over\n"
        "2 MiB, symlinks, .git and everything .gitignore excludes are skipped; every run says how many of each.\n"
        "Source is cut into chunks of 12-48 lines (at blank lines and before function / type / heading lines) and\n"
        "the chunks are what `search` ranks (bm25, the path counts a little). Symbols come from a ctags-class scanner\n"
        "(C, C++, C#, Java, Rust, Go, JS/TS, Python, shell, Markdown headings, CMake); it finds definitions by their\n"
        "shape, it is not a compiler. Words are letters, digits and `_`, so __readgsqword and sub_180001250 are one\n"
        "word each and 0x40 matches the literal 0x40.\n"
        "\n"
        "Decompiled functions go into table fn_text (module, sha, rva, name, text) with the FTS index fn_fts. In\n"
        "`sql` the temp view fn_text is that module's rows, so a query can mix both worlds (help sql, howto\n"
        "code-search-together). Exit: 0 ok, 1 query error, 2 no index / bad usage, 3 indexing failed.\n",
        "search: `N. path:LINE [lang] score S (lines a-b)` then the snippet with hits in guillemets (bold on a\n"
        "terminal), or the matching lines with --context; decompiled hits are `module+0xRVA name [decompiled]`.\n"
        "A query that is not valid FTS5 is retried as a literal AND of its words, and says so on stderr.\n"
        "symbols / refs: `path:LINE kind scope::name` / `path:LINE:  <the line>`. stats: counts per language.\n",
        "reverseme code index ~/src/mylib --exclude 'third_party/*'\n"
        "reverseme code index --decompiled mylib.dll\n"
        "reverseme code search \"__readgsqword AND 0x58\" --in decompiled --limit 5\n"
        "reverseme code search \"NEAR(sub_180001250 0x40, 30)\" --in decompiled --context 2\n"
        "reverseme code symbols HandlePacket --kind function\n"
        "reverseme sql mylib.dll \"SELECT f.display FROM functions f JOIN fn_text t ON t.rva = f.rva WHERE t.id IN\n"
        "    (SELECT rowid FROM code.fn_fts WHERE fn_fts MATCH '_CxxThrowException')\"\n",
        "sql digest strings findstr topic:code-index howto:code-search-together howto:code-find-by-calls",
        "all"});
}

void AddTopicsCode(std::vector<Topic>& v) {
    static const std::string body =
        "`reverseme code index` writes <cache>/code.sqlite (override: $REVERSEME_CODE_DB, --code-db). Tables:\n\n"
        + std::string(rmcode::kCodeTablesDoc) +
        "\nIn `reverseme sql <module>` the file is attached read-only as schema `code`; the temp views code_files,\n"
        "code_lines, code_symbols, code_refs and fn_text (this module's functions) are ready to use. The FTS tables\n"
        "must be named in full: code.code_fts and code.fn_fts, and MATCH needs the table name on its left:\n"
        "  SELECT f.display FROM functions f JOIN fn_text t ON t.rva = f.rva\n"
        "   WHERE t.id IN (SELECT rowid FROM code.fn_fts WHERE fn_fts MATCH 'sub_180001250 AND 0x40')\n"
        "Tokenizer: unicode61 with `_` as a letter, so identifiers are single words. FTS5 syntax:\n"
        "  AND OR NOT   NEAR(a b, 10)   \"exact phrase\"   prefix*   ^first-word   path:name   -excluded\n"
        "fn_text.name is the name at decompile time; join on rva, not on the name, when you rename things.\n";
    v.push_back({"code-index", "The code index: source and decompiled text in SQLite (FTS5)", body.c_str()});
}

} // namespace rmhelp
