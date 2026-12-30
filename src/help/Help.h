// Help.h -- the CLI's self-documentation entry points (src/help/). Nothing here loads a
// module, reads the store or touches a cache: help must work with no binary at hand.
#pragma once
#include <string>
#include <utility>
#include <vector>

namespace rmhelp {

// `reverseme` with no arguments: the short overview (<= 40 lines).
void PrintOverview();

// `reverseme help ...`, `reverseme howto ...`, `reverseme apropos ...`, `reverseme docs ...`.
// argv[1] is the verb ("help", "--help", "-h", "howto", "apropos", "docs").
int RunHelp(int argc, char** argv);
int RunHowto(int argc, char** argv);
int RunApropos(int argc, char** argv);
int RunDocs(int argc, char** argv);

// `<verb> --help` / `<verb> -h`: when argv[1] is a documented verb (or alias) and the
// arguments ask for help, print its entry and return true (rc = 0).
bool MaybeVerbHelp(int argc, char** argv, int& rc);

// Usage error for a known verb: prints the synopsis and "see `reverseme help <verb>`"
// on stderr and returns 2. Call sites that already printed their own usage line use
// UsageHint, which prints only the pointer to the full entry.
int UsageError(const char* verb);
int UsageHint(const char* verb);

// Unknown verb: "unknown command" plus did-you-mean suggestions on stderr; returns 2.
int UnknownVerb(const char* verb);

// Unknown subcommand of a verb that has them (names, types, sigs, symbols): ONE line naming
// it with the closest valid subcommands, then the one-line synopsis; returns 2.
int UnknownSub(const char* verb, const std::string& sub, const std::vector<std::string>& subs, const char* synopsis);

// True when `verb` is a documented verb or alias.
bool IsKnownVerb(const char* verb);

// The guides compiled into the binary (docs/release/*.md, `reverseme docs`): {name, title}.
std::vector<std::pair<std::string, std::string>> EmbeddedDocList();

// True when the verb's OPTIONS (help registry) declare `flag` itself, e.g. calltree's
// direction `--out` or decompile-all's `--out <dir>`. main() leaves such a flag to the verb
// instead of treating it as the global stdout redirect (`--out-file` is always global).
bool VerbOwnsFlag(const char* verb, const char* flag);

} // namespace rmhelp
