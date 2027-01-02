// XexCache.h -- transparent XEX use: extract once to a content-addressed cache, hand the PE to the rest of the tool.
#pragma once
#include <string>
#include <vector>

namespace xexcache {

// True when `path` is a regular file that starts with the XEX2 magic.
bool IsXexFile(const std::string& path);
// The same for Linux programs: an x86-64 ELF is read through a converted image (elf/ElfPe.h), cached as <sha16>.elfpe.
bool IsElfFile(const std::string& path);
// A module token that means an ELF program (an existing file, one named before, or *.so / *.so.N): its module name.
bool ElfName(const std::string& token, std::string& name);
bool ResolveElf(const std::string& name, std::string& pePath, std::string& elfPath, std::string& err);
// Extract (or reuse) the flat PE for a .xex or an ELF. Cache: <cache>/<sha16>.xexpe, keyed by file content (sha256),
// with an mtime/size index (xexmap.tsv) so an unchanged file is not re-hashed.
bool Materialize(const std::string& xexPath, std::string& pePath, std::string& err);
// Resolve a user-typed module token ("halo3_tag_play.xex", "halo3_tag_play", a path) to a cached PE.
// Looks in: the token as a path, REVERSEME_DLL_ROOTS (two levels), the dll cache candidates passed in.
bool ResolveModule(const std::string& token, std::string& pePath, std::string& xexPath);
// Rewrites `--dll X.xex` values and any argument that is an existing XEX file (verbs after argv[1]).
// Returns the new argument list when something changed.
bool RewriteArgs(int argc, char** argv, std::vector<std::string>& out);

}  // namespace xexcache
