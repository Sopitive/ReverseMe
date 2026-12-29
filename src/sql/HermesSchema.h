#pragma once
// sql/HermesSchema.h -- the tables of the standalone Hermes bundle database (`reverseme db --hermes BUNDLE`, queried with
// `reverseme sql --hermes BUNDLE "<query>"`; docs/HERMES.md). Independent of the per-module schema (Schema.h is untouched).
#include <cstring>
#include <string>

namespace rmsql {

struct HermesTable { const char* name; const char* ddl; const char* doc; const char* example; };

static const HermesTable kHermesTables[] = {
{ "hermes_meta", "CREATE TABLE hermes_meta(key TEXT PRIMARY KEY, value TEXT)",
  "key, value   kind=hermes, bundle, version, size, functions, strings, modules, built_utc, rows_<table>\n", "SELECT * FROM hermes_meta;" },
{ "hermes_strings",
  "CREATE TABLE hermes_strings(id INTEGER PRIMARY KEY, kind TEXT, utf16 INTEGER, length INTEGER, offset INTEGER, hash INTEGER, text TEXT)",
  "one row per string-table entry: kind = identifier|string, length in characters, offset into the string storage, text = UTF-8\n",
  "SELECT id, text FROM hermes_strings WHERE text LIKE 'https://%' AND kind = 'string';" },
{ "hermes_funcs",
  "CREATE TABLE hermes_funcs(id INTEGER PRIMARY KEY, name TEXT, offset INTEGER, size INTEGER, params INTEGER, frame INTEGER, env_size INTEGER, flags TEXT, module_id INTEGER, parent INTEGER)",
  "one row per function: name = NULL when anonymous, offset = file offset of its bytecode, module_id = the Metro module that owns it\n"
  "(NULL if none), parent = the function whose code creates the closure\n",
  "SELECT id, name, size FROM hermes_funcs WHERE module_id = 1659 AND name IS NOT NULL;" },
{ "hermes_xrefs", "CREATE TABLE hermes_xrefs(string_id INTEGER, func_id INTEGER)",
  "which functions load which strings (any string operand: constant loads, property names, regexps)\n",
  "SELECT f.id, f.name FROM hermes_xrefs x JOIN hermes_funcs f ON f.id = x.func_id JOIN hermes_strings s ON s.id = x.string_id WHERE s.text = 'XBL3.0 x=';" },
{ "hermes_modules", "CREATE TABLE hermes_modules(id INTEGER PRIMARY KEY, func_id INTEGER, size INTEGER, functions INTEGER, hint TEXT, deps TEXT, deps_complete INTEGER)",
  "Metro modules (__d calls): func_id = the factory, functions = how many functions it owns, hint = names it exports,\n"
  "deps = comma list of dependency module ids in dependencyMap order\n",
  "SELECT id, hint FROM hermes_modules WHERE hint LIKE '%Service%';" },
{ "hermes_deps", "CREATE TABLE hermes_deps(module_id INTEGER, slot INTEGER, dep_id INTEGER)",
  "one row per dependencyMap entry (module_id requires dep_id as dependencyMap[slot])\n",
  "SELECT module_id FROM hermes_deps WHERE dep_id = 770;" },
{ "hermes_urls", "CREATE TABLE hermes_urls(string_id INTEGER, kind TEXT, host TEXT, text TEXT)",
  "endpoint inventory (`hermes urls`): kind = url|host|path; host is empty for path templates\n",
  "SELECT host, count(*) FROM hermes_urls WHERE kind = 'url' GROUP BY host ORDER BY 2 DESC;" },
};

inline std::string HermesSchemaDoc() {
    std::string s;
    for (const auto& t : kHermesTables) { s += std::string(t.name) + "\n"; for (const char* p = t.doc; *p;) { const char* e = strchr(p, '\n'); s += "    " + std::string(p, e ? e - p : strlen(p)) + "\n"; if (!e) break; p = e + 1; } s += "    e.g. " + std::string(t.example) + "\n"; }
    return s;
}

} // namespace rmsql
