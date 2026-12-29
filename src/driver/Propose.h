#pragma once
// driver/Propose.h -- name / note proposals from a driver Report (written with pex::Apply as by=driver).
#include "driver/Model.h"
#include "pex/Propose.h"

namespace drv {
std::vector<pex::Proposal> BuildProposals(const Report& R);
} // namespace drv
