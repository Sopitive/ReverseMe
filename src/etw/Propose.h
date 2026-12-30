#pragma once
// etw/Propose.h -- name / note proposals derived from a decoded module (written with pex::Apply as by=etw).
#include "etw/Load.h"
#include "pex/Propose.h"

namespace etw {
std::vector<pex::Proposal> BuildProposals(const ModuleEtw& m);
} // namespace etw
