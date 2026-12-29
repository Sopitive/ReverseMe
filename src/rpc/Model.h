#pragma once
// rpc/Model.h -- what the RPC / COM-RPC recovery produces (docs/RPC.md).
#include "rpc/Img.h"

namespace rpcx {

struct Param {
    std::string type;                 // MIDL-like type text: "wchar_t*", "struct T0x1A2", "interface{guid}*"
    std::string attrs;                // "in", "out", "in,out", plus "string", "size_is(a2)", "context_handle", "unique", "ref"
    uint32_t stackOff = 0, typeOff = 0; uint16_t flags = 0;
    bool isRet = false, undecoded = false, base = false;
    std::string note;                 // why it could not be decoded
};

struct Proc {
    uint32_t opnum = 0, fmtOff = 0, serverRva = 0, stackSize = 0, rpcFlags = 0;
    uint8_t oiFlags = 0;
    std::string name, nameSrc;        // name: "" = generic; nameSrc "label" when it came from a label string / event name of the client wrapper (ScanLabels.cpp)
    std::string aliases;              // other labels of client wrappers of the same opnum ("WLIDCAcquireTokens" next to "WLIDCAcquireTokensEx")
    std::string handle;               // handle: "implicit auto", "explicit primitive @a1", "none (object)"
    bool delegated = false, isObject = false, async = false, hasPipes = false, hasReturn = false, ok = false, newCorr = false;
    std::vector<Param> params;
    std::string undecodable;          // "" when the whole procedure was decoded
    int ndr64Params = -1;             // NumberOfParams of the NDR64 twin (-1 = none), cross-check only
    std::string ndr64Note;            // what differs, when it does
    int ndr64State = 0;               // 0 no twin, 1 twin agrees (params, flags, stack offsets), 2 twin differs
    std::string sig(const std::string& name) const;       // one-line MIDL-like signature
    int nUndecoded() const { int n = 0; for (auto& p : params) n += p.undecoded; return n; }
};

struct Endpoint { std::string protseq, endpoint; };

struct TypeDef { std::string name, body; };

struct Iface {
    std::string kind;                 // server | client | com (a ProxyFileInfo / stub vtable entry)
    std::string uuid, transfer, name, nameSrc;   // name: from the proxy name table or (rpc --win) the registry; nameSrc says which; "" if unknown
    uint16_t major = 0, minor = 0;
    uint32_t rva = 0, flags = 0, infoRva = 0, stubDescRva = 0, procFmtRva = 0, fmtOffRva = 0, typeFmtRva = 0;
    uint32_t dispRva = 0, routinesRva = 0, mgrEpvRva = 0, proxyVtblRva = 0, stubVtblRva = 0, pfiRva = 0, ndr64Rva = 0;
    uint32_t midlVersion = 0, ndrVersion = 0, nSyntax = 0, nProcs = 0;
    bool hasNdr32 = false, hasNdr64 = false, stubless = true, async = false, serverLayout = false;   // serverLayout: infoRva is a MIDL_SERVER_INFO
    std::string countBasis;           // how nProcs was established
    std::vector<Endpoint> endpoints;
    std::vector<Proc> procs;
    std::vector<TypeDef> types;
    std::vector<uint32_t> registeredAt;                    // functions that pass this interface to RpcServerRegisterIf*
    std::vector<std::string> notes;
    int nReal() const { int n = 0; for (auto& p : procs) n += !p.delegated; return n; }          // procedures with a format string of their own
    int nDecoded() const { int n = 0; for (auto& p : procs) n += !p.delegated && p.ok && p.undecodable.empty(); return n; }
    int nUndecodedProcs() const { return nReal() - nDecoded(); }
    int nUndecodedParams() const { int n = 0; for (auto& p : procs) n += p.delegated ? 0 : p.nUndecoded(); return n; }
};

struct CallSite {
    uint32_t rva = 0, func = 0, argRva = 0;               // call instruction, containing function, the table the argument names
    std::string api, uuid; int opnum = -1; uint32_t procOff = 0;
    std::string how;                                       // how the interface / opnum was recovered
    std::string callerName;
    std::string label, labelSrc;                           // the one identifier-like string (or TraceLogging event name) of the calling function; labelSrc: string | etw
};

struct StrHit { std::string kind, text; uint32_t rva = 0; };   // alpc-port | binding | protseq | endpoint

struct NameProp { uint32_t rva = 0; std::string name, kind, why, by = "rpc", confidence = "med"; };   // kind: func | data;  by: rpc | label

struct Result {
    std::string module, path;
    std::vector<Iface> ifaces;
    std::vector<CallSite> calls;
    std::vector<StrHit> strings;
    std::vector<NameProp> names;
    std::vector<std::string> warnings, services;           // services: the services that run the file (rpc scan --win)
    bool usesRpc = false;
};

} // namespace rpcx
