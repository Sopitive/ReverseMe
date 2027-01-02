// HelpData.h -- the help registry: one entry per verb, concept topic, task recipe and
// environment variable. Everything `reverseme help|howto|apropos|docs` prints comes from
// here; `help --markdown` / `help --man` render the same data as docs/COMMANDS.md and
// reverseme.1. `help --selfcheck` compares the verb table with the dispatcher (the list is
// generated from src/Cli.cpp at build time), so a verb cannot be added without an entry.
//
// Text conventions (the renderers rely on them; see HelpCore.cpp):
//   synopsis    one invocation per line, each starting "reverseme ".
//   args        "<name>   explanation" lines; continuation lines start with spaces.
//   options     "--flag ARG   explanation (default X)" lines; continuation lines indented.
//   description / output   free text, pre-wrapped at <= 92 columns, blank line = paragraph.
//   examples    a line starting "reverseme " is a command (its verb is checked by
//               --selfcheck); the indented lines under it say what it shows.
//   see_also    space-separated: verb names, "topic:<id>", "howto:<id>".
#pragma once
#include <string>
#include <vector>

namespace rmhelp {

struct VerbDoc {
    const char* name;          // canonical verb, as dispatched
    const char* aliases;       // space-separated other spellings the dispatcher accepts ("" = none)
    const char* category;      // a Category id (kCategories in HelpCore.cpp)
    const char* summary;       // one line, no trailing period
    const char* synopsis;
    const char* args;
    const char* options;
    const char* description;
    const char* output;        // how to read what it prints
    const char* examples;
    const char* see_also;
    const char* platforms;     // e.g. "all" or "Linux, Windows (live backend differs)"
};

struct Topic {
    const char* id;            // `help <id>`
    const char* title;
    const char* body;
};

struct Recipe {
    const char* id;            // `howto <id>`
    const char* title;         // "Find a function from a string it uses"
    const char* keywords;      // extra search words for apropos
    const char* body;          // numbered steps: commands + what to look for
};

struct EnvVar {
    const char* name;
    const char* group;         // "store", "performance", "decompiler", "debug", ...
    const char* text;
};

// Each Help*.cpp file contributes its part of the registry.
void AddVerbsDecompile(std::vector<VerbDoc>& v);
void AddVerbsNavigate(std::vector<VerbDoc>& v);
void AddVerbsXrefs(std::vector<VerbDoc>& v);
void AddVerbsFlow(std::vector<VerbDoc>& v);
void AddVerbsData(std::vector<VerbDoc>& v);
void AddVerbsClasses(std::vector<VerbDoc>& v);
void AddVerbsTypes(std::vector<VerbDoc>& v);
void AddVerbsImport(std::vector<VerbDoc>& v);
void AddVerbsNames(std::vector<VerbDoc>& v);
void AddVerbsTeam(std::vector<VerbDoc>& v);
void AddVerbsTriage(std::vector<VerbDoc>& v);
void AddVerbsPatch(std::vector<VerbDoc>& v);
void AddVerbsCrypto(std::vector<VerbDoc>& v);
void AddVerbsYara(std::vector<VerbDoc>& v);
void AddVerbsAi(std::vector<VerbDoc>& v);
void AddVerbsHybrid(std::vector<VerbDoc>& v);    // hybrid (HelpVerbsHybrid.cpp, docs/HYBRID.md)
void AddVerbsWhole(std::vector<VerbDoc>& v);
void AddVerbsSdk(std::vector<VerbDoc>& v);
void AddVerbsWinapp(std::vector<VerbDoc>& v);    // inventory, reg, winmd, com (HelpVerbsWinapp.cpp)
void AddVerbsXex(std::vector<VerbDoc>& v);        // xex (HelpVerbsXex.cpp, docs/XEX.md)
void AddVerbsEtw(std::vector<VerbDoc>& v);        // etw (HelpVerbsEtw.cpp)
void AddVerbsPpc(std::vector<VerbDoc>& v);        // ppc (HelpVerbsPpc.cpp, docs/PPC.md)
void AddVerbsHermes(std::vector<VerbDoc>& v);     // hermes (HelpVerbsHermes.cpp)
void AddVerbsLua(std::vector<VerbDoc>& v);        // lua (HelpVerbsLua.cpp)
void AddVerbsWasm(std::vector<VerbDoc>& v);       // wasm (HelpVerbsWasm.cpp)
void AddVerbsPdb(std::vector<VerbDoc>& v);        // pdb (HelpVerbsPdb.cpp)
void AddVerbsProto(std::vector<VerbDoc>& v);      // protobuf, typediff (HelpVerbsProto.cpp)
void AddVerbsDwarf(std::vector<VerbDoc>& v);      // dwarf (HelpVerbsDwarf.cpp)
void AddVerbsDriver(std::vector<VerbDoc>& v);     // driver (HelpVerbsDriver.cpp)
void AddVerbsWaAppx(std::vector<VerbDoc>& v);     // appx (HelpVerbsWaAppx.cpp)
void AddVerbsRpc(std::vector<VerbDoc>& v);        // rpc (HelpVerbsRpc.cpp)
void AddVerbsWaToken(std::vector<VerbDoc>& v);    // token (HelpVerbsWaToken.cpp)
void AddVerbsCompare(std::vector<VerbDoc>& v);
void AddVerbsLive(std::vector<VerbDoc>& v);
void AddVerbsCrash(std::vector<VerbDoc>& v);
void AddVerbsUnreal(std::vector<VerbDoc>& v);
void AddVerbsScript(std::vector<VerbDoc>& v);
void AddVerbsMisc(std::vector<VerbDoc>& v);
void AddVerbsSql(std::vector<VerbDoc>& v);
void AddVerbsCode(std::vector<VerbDoc>& v);
void AddTopics(std::vector<Topic>& v);
void AddTopics2(std::vector<Topic>& v);
void AddTopicsSql(std::vector<Topic>& v);
void AddTopicsCode(std::vector<Topic>& v);
void AddTopicsAsk(std::vector<Topic>& v);
void AddRecipes1(std::vector<Recipe>& v);
void AddRecipes2(std::vector<Recipe>& v);
void AddRecipes3(std::vector<Recipe>& v);
void AddRecipesSql(std::vector<Recipe>& v);
void AddRecipesAsk(std::vector<Recipe>& v);
void AddRecipesImport(std::vector<Recipe>& v);
void AddRecipesInstr(std::vector<Recipe>& v);
void AddEnvVars(std::vector<EnvVar>& v);

const std::vector<VerbDoc>& Verbs();
const std::vector<Topic>& Topics();
const std::vector<Recipe>& Recipes();
const std::vector<EnvVar>& EnvVars();

} // namespace rmhelp
