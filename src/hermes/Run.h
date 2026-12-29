#pragma once
// hermes/Run.h -- entry points of the Hermes bytecode reader (docs/HERMES.md). argv[1] is the verb ("hermes").
#include <string>
#include <vector>
namespace hbc {
int RunHermes(int argc, char** argv);   // hermes <bundle|--win DIR> info|strings|funcs|dis|decomp|xref|modules|urls ...

// `db --hermes <bundle>`: the standalone bundle database (tables hermes_*, sql/HermesSchema.h).
struct HermesDbOpts { std::string bundle, out; bool quiet = false; };
int BuildHermesDb(const HermesDbOpts& o, std::string& err);
// the Xbox app's bundle under a mounted Windows volume (Program Files/WindowsApps/Microsoft.GamingApp_*/Bundle/index.bundle)
bool FindXboxBundle(const std::string& winDir, std::string& path, std::string& err);
} // namespace hbc
