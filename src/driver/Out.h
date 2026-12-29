#pragma once
// driver/Out.h -- text / JSON renderers of a driver Report.
#include "driver/Model.h"

namespace drv {

struct Show { bool all = true, ioctls = false, dispatch = false, callbacks = false, imports = false, names = false, wdf = false, filter = false, json = false; };

std::string FnLabel(const Report& R, uint32_t rva);        // "name (+0xRVA)" with the name in effect, else "+0xRVA"
void Print(const Report& R, const Show& s);
std::string ToJson(const Report& R, const Show& s);
std::string CtlCodeText(uint32_t code);                      // CTL_CODE(0x22, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

} // namespace drv
