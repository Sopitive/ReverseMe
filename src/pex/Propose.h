#pragma once
// pex/Propose.h -- write name / tag / note proposals from an analysis verb (by=etw, by=driver) into the annotation store.
// The rules are the same as `sigs --apply`: a function that already has a name from anywhere else keeps it (the proposal
// then only adds its tags and, if there is none, its note); a proposed name already used in the module is not written.
#include <cstdint>
#include <string>
#include <vector>

namespace pex {

struct Proposal {
    uint32_t rva = 0;
    std::string name;                  // "" = annotate only
    std::string note, evidence, confidence = "med";
    std::vector<std::string> tags;
};

struct ApplyStats { size_t named = 0, annotated = 0, keptName = 0, same = 0, nameClash = 0; };

// Dedupes proposals by rva (names are merged so the first wins) and by name (a name proposed for two functions is dropped for both).
void Normalize(std::vector<Proposal>& props);

// `by` is the record's "by" field (e.g. "etw"). dry = count only. Returns false with err when the store cannot be written.
bool Apply(const std::string& by, const std::string& modName, const std::string& path, uint64_t base,
           const std::vector<Proposal>& props, bool dry, ApplyStats& st, std::string& err);

} // namespace pex
