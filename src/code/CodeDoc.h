#pragma once
// code/CodeDoc.h -- the text of the code index tables (help code-index, docs). No dependencies: help includes it.

namespace rmcode {

// What a query can rely on, for `help sql` and the docs (kept next to the DDL it describes).
static const char* const kCodeTablesDoc =
    "code_files     id, root, path, rel, lang, sha, bytes, lines, mtime, indexed   one row per indexed file\n"
    "code_lines     file, line, text                                              every line of every file\n"
    "code_chunks    id, file, line_from, line_to                                  the blocks code_fts is built over\n"
    "code_fts       FTS5(text, path); rowid = code_chunks.id                      full-text search of source\n"
    "code_symbols   file, line, kind, name, scope                                 functions, types, macros, headings\n"
    "code_refs      file, line, name                                              identifier occurrences\n"
    "fn_text        id, module, sha, rva, name, bytes, lines, csha, text          decompiled C of a module's functions\n"
    "fn_fts         FTS5(text) over fn_text; rowid = fn_text.id                   full-text search of decompiled code\n";

} // namespace rmcode
