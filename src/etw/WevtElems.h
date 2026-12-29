#pragma once
// etw/WevtElems.h -- one parser per element list of a WEVT provider (internal to Wevt*.cpp).
#include "etw/Model.h"
#include "etw/Rd.h"

namespace etw {
void ParseChan(const Rd& r, uint32_t o, Provider& p);
void ParseLevl(const Rd& r, uint32_t o, Provider& p);
void ParseOpco(const Rd& r, uint32_t o, Provider& p);
void ParseTask(const Rd& r, uint32_t o, Provider& p);
void ParseKeyw(const Rd& r, uint32_t o, Provider& p);
void ParseMaps(const Rd& r, uint32_t o, Provider& p);
void ParseTtbl(const Rd& r, uint32_t o, Provider& p);
void ParseEvnt(const Rd& r, uint32_t o, Provider& p);
void ParsePrva(const Rd& r, uint32_t o, Provider& p);
} // namespace etw
