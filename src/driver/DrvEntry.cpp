// driver/Entry.cpp -- the PE entry point of a driver and the DriverEntry behind it.
//
// The linker's entry is normally GsDriverEntry: `call __security_init_cookie; call DriverEntry` (or a tail jmp). It is recognised by
// its size (a few instructions) and its shape (direct calls to code, no stores through its arguments); the real DriverEntry is the
// last direct call / jump target, the cookie initialiser the first.
#include "driver/Analyze.h"

namespace drv {

void FindEntry(Ctx& c) {
    Report& R = *c.R; R.entry = c.ci.entry; R.realEntry = c.ci.entry;
    if (!R.entry) { R.notes.push_back("the image has no entry point"); return; }
    const pex::Fn* f = c.ci.FnAt(R.entry);
    std::vector<pex::Ins> code;
    code = c.Code(R.entry);
    uint32_t sz = f ? f->end - f->begin : (code.empty() ? 0x60 : code.back().rva + code.back().len - R.entry);
    std::vector<uint32_t> targets; size_t stores = 0;
    for (auto& x : code) {
        if ((x.mn == pex::M_CALL || x.mn == pex::M_JMP) && x.target && c.IsCodeRva(x.target) && !(x.target >= R.entry && x.target < R.entry + sz)) targets.push_back(x.target);
        if (x.mn == pex::M_MOV && x.op[0].k == pex::Op::Mem && x.op[0].reg != pex::RSP && x.op[0].reg != pex::RIP) ++stores;
    }
    if (sz <= 0x80 && !targets.empty() && stores == 0) {
        R.gsEntry = true; R.realEntry = targets.back();
        if (targets.size() >= 2) R.cookieInit = targets.front();
    }
}

} // namespace drv
