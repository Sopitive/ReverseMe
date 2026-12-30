#pragma once
// driver/IoctlImpl.h -- the IoControlCode tracker used by FindIoctls (see Ioctl.cpp).
#include "driver/Analyze.h"

namespace drv {

struct IoT {                                 // what a register is known to hold
    enum K : uint8_t { Unk, Irp, Stack, Code, Const, Addr } k = Unk;    // Irp, its CurrentStackLocation, "IoControlCode + d", the constant d, the image address d (rva)
    int64_t d = 0;
};

class IoctlScan {
public:
    explicit IoctlScan(Ctx& cx) : c(cx) {}
    // Scan one function. `in` = register taint at entry; wdf = the IoControlCode is the 5th (stack) argument.
    void Scan(uint32_t fn, const IoT in[16], int depth, bool wdf);
private:
    struct Bound { bool set = false; int64_t n = 0, d = 0; };
    struct Table { bool set = false; uint32_t rva = 0, base = 0; int64_t d = 0; };
    void Row(uint32_t fn, const std::vector<pex::Ins>& code, uint32_t code_, uint32_t handler, const char* src);
    void Summarize(const std::vector<pex::Ins>& code, uint32_t handler, Ioctl& row);
    void Cmp(uint32_t fn, const std::vector<pex::Ins>& code, size_t i, int64_t imm, int64_t d, Bound& bound, bool isSub);
    void JumpTable(uint32_t fn, const std::vector<pex::Ins>& code, const Table& t, const Bound& b);
    Ctx& c; std::set<uint32_t> visited; const char* src_ = "irp";
};

} // namespace drv
