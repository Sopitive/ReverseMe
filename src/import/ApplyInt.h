#pragma once
// import/ApplyInt.h -- private to import/Apply*.cpp: the state one import run shares between its phases.
#include "import/Apply.h"
#include "import/TypeBuild.h"
#include "Annotations.h"
#include "types/User.h"

namespace rmimport {

struct Ctx {
    const Doc& d; const Opts& o; const Env& e; Report& r;
    std::string tool, by;                                   // tool = d.tool ("ida"|"ghidra"|"file"), by = who the records name
    std::map<uint32_t, annot::Record> cur;                  // the store as loaded (last write wins)
    std::map<uint32_t, annot::Record> work;                 // records this run changes
    std::map<uint32_t, std::map<std::string, std::vector<std::string>>> blocks;   // rva -> category -> note blocks
    std::set<std::string> active;                           // categories this run regenerates
    types::UserStore store; bool typesDirty = false, appliedDirty = false;
    Mapper mp; TypeReport trep; bool typesBuilt = false;
    Ctx(const Doc& d_, const Opts& o_, const Env& e_, Report& r_) : d(d_), o(o_), e(e_), r(r_) {}
    annot::Record& rec(uint32_t rva);                       // the staged record for rva (a copy of the stored one, or fresh)
    std::string prefix() const { return "[import:" + tool + "] "; }
    std::string evidence() const { return "imported from " + e.srcDesc; }
};

std::string Hex(uint32_t v);
void PhaseNames(Ctx& c);                      // ApplyNames.cpp
bool PhaseTypes(Ctx& c, std::string& err);    // ApplyTypes.cpp: user types store
void PhaseProtos(Ctx& c);                     // ApplyProtos.cpp: applied arg / return / global types
void PhaseNotes(Ctx& c);                      // ApplyNotes.cpp: comments, bookmarks, locals, hints -> note blocks
void AddBlock(Ctx& c, uint32_t rva, const std::string& cat, const std::string& kind, const std::string& text);
bool Commit(Ctx& c, std::string& err);        // ApplyCommit.cpp: merge blocks into records, write the stores + report

} // namespace rmimport
