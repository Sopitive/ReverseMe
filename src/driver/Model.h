#pragma once
// driver/Model.h -- what `driver <module>` recovers from a kernel-mode driver image (docs/DRIVER.md). All addresses are RVAs.
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace drv {

struct Import { std::string dll, name; uint32_t slot = 0; };

struct Dispatch {                       // DriverObject->MajorFunction[mj] = handler
    int mj = 0; std::string mjName; uint32_t handler = 0, insn = 0, fn = 0;
};
struct Slot { std::string field; uint32_t handler = 0, insn = 0, fn = 0; };    // DriverUnload / DriverStartIo / AddDevice / FastIoDispatch...

struct DevName { std::string text, kind; uint32_t rva = 0; bool wide = true; std::vector<uint32_t> fns; std::vector<std::string> apis; };

struct Ioctl {
    uint32_t code = 0, deviceType = 0, function = 0, method = 0, access = 0;
    uint32_t handler = 0;               // first instruction of the code that runs for this value
    uint32_t fn = 0;                    // the function holding the comparison
    std::string source;                 // irp | wdf | table
    std::vector<uint32_t> callees;      // internal functions called by the handler block
    std::vector<std::string> imports;   // kernel APIs called by the handler block
};

struct WdfCall { uint32_t insn = 0, fn = 0; unsigned index = 0; std::string name; };

struct FltOp { int mj = 0; std::string mjName; uint32_t pre = 0, post = 0, flags = 0; };
struct FltCtx { unsigned type = 0; std::string typeName; uint32_t size = 0, poolTag = 0, cleanup = 0, alloc = 0, free = 0; };
struct Filter {
    bool found = false; uint32_t reg = 0; unsigned version = 0, flags = 0;
    std::vector<FltOp> ops; std::vector<FltCtx> ctxs; std::vector<std::pair<std::string, uint32_t>> callbacks;   // unload, instance setup, ...
};

struct Callback {                       // a routine handed to a kernel registration API
    std::string api, role; uint32_t site = 0, fn = 0, target = 0; bool candidate = false;   // candidate: found among stack-built structure fields, not as a direct argument
};

struct Report {
    std::string path, module; uint64_t imageBase = 0; std::vector<std::string> kinds; std::string primaryKind; bool x64 = true;
    uint32_t entry = 0, realEntry = 0; bool gsEntry = false; uint32_t cookieInit = 0;
    std::vector<Import> imports; std::vector<Dispatch> dispatch; std::vector<Slot> slots;
    std::vector<DevName> names; std::vector<Ioctl> ioctls; std::vector<WdfCall> wdf; unsigned wdfMinor = 0, wdfMajor = 0, wdfCount = 0; uint32_t wdfTable = 0;
    Filter filter; std::vector<Callback> callbacks; std::vector<std::string> notes;
    std::map<uint32_t, uint32_t> fnSize;
};

} // namespace drv
