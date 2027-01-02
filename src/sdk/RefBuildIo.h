#pragma once
// sdk/RefBuildIo.h -- the platform pieces of `sdk refbuild` (RefBuild.cpp): an HTTP(S) GET that follows
// redirects, .tar.gz / .zip extraction, Python-glob / fnmatch matching, and running a tool with captured output.
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace refbuild {

struct GetOpts { const char* agent = "reverseme-refbuild"; uint64_t maxBytes = 0; bool keepTls = false; };   // maxBytes 0 = no limit; keepTls: no redirect from https to http
// GET url (http or https, up to 10 redirects) into `dest` (written as dest.part, then renamed).
bool Download(const std::string& url, const std::string& dest, std::string& err, const GetOpts& o = {});

// Extract a .tar / .tar.gz into root: the first `strip` path components dropped; links, members whose
// path has a '..' component, and members left with no path are skipped.
bool ExtractTar(const std::string& archive, const std::string& root, int strip, std::string& err);
// Extract every member of a .zip into root (zipfile.extractall: '', '.', '..' components dropped).
bool ExtractZip(const std::string& archive, const std::string& root, std::string& err);

// fnmatch.fnmatch (POSIX): '*' and '?' also match '/'; [seq] and [!seq].
bool FnMatch(const std::string& pat, const std::string& name);
// glob.glob(root + "/" + pattern, recursive=True), returned relative to root and sorted. Hidden names
// match only a pattern component that itself starts with '.'.
std::vector<std::string> Glob(const std::string& root, const std::string& pattern);

// Run argv (searched on PATH) in cwd with env overrides; stdout / stderr captured separately.
// Returns the exit code, or -1 when it could not start (err says why).
int RunCapture(const std::vector<std::string>& argv, const std::string& cwd,
               const std::vector<std::pair<std::string, std::string>>& env, std::string& out, std::string& err);

} // namespace refbuild
