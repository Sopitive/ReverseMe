// instr/JsNative.cpp — the `__n` object: the native primitives the JavaScript prelude builds the
// Frida-compatible API from. Addresses cross as BigInt, bulk data as ArrayBuffer, tables as JSON.
#include "instr/JsImpl.h"

#include <cstdio>
#include <cstring>

namespace instr {

#define NFN(name) static JSValue n_##name(JSContext* c, JSValueConst, int argc, JSValueConst* argv)
#define IM Js::Impl& im = *Js::Impl::Of(c)
#define ARG_U64(var, i) uint64_t var = 0; if (argc <= (i) || !ToU64(c, argv[i], var)) return JS_EXCEPTION

static JSValue Big(JSContext* c, uint64_t v) { return JS_NewBigUint64(c, v); }
static JSValue Text(JSContext* c, const std::string& s) { return JS_NewStringLen(c, s.data(), s.size()); }
static std::string H(uint64_t v) { return "\"" + Hex(v) + "\""; }

NFN(read) {
    IM; ARG_U64(a, 0); ARG_U64(n, 1);
    if (n > (64u << 20)) return Throw(c, "read: " + std::to_string(n) + " bytes is too much");
    std::vector<uint8_t> b((size_t)n);
    if (n && !im.tg.read(a, b.data(), b.size())) return Throw(c, "access violation reading " + Hex(a) + " (" + std::to_string(n) + " bytes)");
    return JS_NewArrayBufferCopy(c, b.data(), b.size());
}

NFN(write) {
    IM; ARG_U64(a, 0); size_t n = 0;
    if (argc < 2) return JS_ThrowTypeError(c, "write(addr, ArrayBuffer)");
    uint8_t* p = JS_GetArrayBuffer(c, &n, argv[1]);
    if (!p) return JS_EXCEPTION;
    if (n && !im.tg.write(a, p, n)) return Throw(c, "access violation writing " + Hex(a) + " (" + std::to_string(n) + " bytes)");
    return JS_UNDEFINED;
}

NFN(modules) {
    IM; (void)argc; (void)argv; std::string o = "[";
    bool first = true;
    for (auto& m : im.tg.modules(true)) {
        o += std::string(first ? "" : ",") + "{\"name\":" + JsonStr(m.name) + ",\"path\":" + JsonStr(m.path) +
             ",\"base\":" + H(m.base) + ",\"size\":" + std::to_string(m.end - m.base) + "}";
        first = false;
    }
    return Text(c, o + "]");
}

NFN(exports) {
    IM; if (argc < 1) return JS_ThrowTypeError(c, "exports(module)");
    Module* m = im.tg.moduleByName(ToStr(c, argv[0]));
    if (!m) return Text(c, "null");
    std::string o = "["; bool first = true;
    for (auto& e : im.tg.exports(*m)) {
        o += std::string(first ? "" : ",") + "{\"name\":" + JsonStr(e.name) + ",\"address\":" + H(e.address) + ",\"function\":" + (e.isFunction ? "true" : "false") + "}";
        first = false;
    }
    return Text(c, o + "]");
}

NFN(scan) {
    IM; ARG_U64(a, 0); ARG_U64(n, 1);
    if (argc < 3) return JS_ThrowTypeError(c, "scan(addr, size, pattern)");
    std::vector<uint64_t> hits; size_t plen = 0; std::string err;
    if (!im.tg.scan(a, n, ToStr(c, argv[2]), hits, plen, err)) return Throw(c, err);
    std::string o = "{\"size\":" + std::to_string(plen) + ",\"hits\":["; bool first = true;
    for (uint64_t h : hits) { o += std::string(first ? "" : ",") + H(h); first = false; }
    return Text(c, o + "]}");
}

NFN(call) {
    IM; ARG_U64(a, 0);
    if (argc < 3) return JS_ThrowTypeError(c, "call(addr, kinds, args)");
    std::string kinds = ToStr(c, argv[1]); std::vector<live::CallArg> args;
    for (size_t i = 0; i < kinds.size(); ++i) {
        JSValue v = JS_GetPropertyUint32(c, argv[2], (uint32_t)i); double d = 0; uint64_t u = 0; bool ok;
        if (kinds[i] == 'i') ok = ToU64(c, v, u); else ok = JS_ToFloat64(c, &d, v) == 0;
        JS_FreeValue(c, v); if (!ok) return JS_EXCEPTION;
        args.push_back(kinds[i] == 'i' ? live::CallArg::i(u) : kinds[i] == 'd' ? live::CallArg::d(d) : live::CallArg::f((float)d));
    }
    live::CallResult r = im.tg.call(a, args);
    if (!r.ok) return Throw(c, "call " + Hex(a) + " failed: " + r.error);
    JSValue o = JS_NewArray(c);
    JS_SetPropertyUint32(c, o, 0, Big(c, r.rax)); JS_SetPropertyUint32(c, o, 1, Big(c, r.xmm0));
    return o;
}

NFN(symbol) {
    IM; ARG_U64(a, 0); (void)argc;
    Target::Sym s = im.tg.symbol(a);
    if (s.module.empty()) return Text(c, "null");
    return Text(c, "{\"module\":" + JsonStr(s.module) + ",\"name\":" + JsonStr(s.name) + ",\"offset\":" + std::to_string(s.offset) +
                   ",\"named\":" + (s.named ? "true" : "false") + ",\"text\":" + JsonStr(im.tg.symbolize(a)) + "}");
}

NFN(backtrace) {
    IM; ARG_U64(sp, 0); ARG_U64(bp, 1); bool acc = argc > 2 && JS_ToBool(c, argv[2]) > 0;
    std::string o = "["; bool first = true;
    for (uint64_t r : im.tg.backtrace(sp, bp, acc)) { o += std::string(first ? "" : ",") + H(r); first = false; }
    return Text(c, o + "]");
}

void InstallNativeCore(Js::Impl& im, JSValue n) {
    JSContext* c = im.ctx;
    struct { const char* name; JSCFunction* fn; int argc; } t[] = {
        { "read", n_read, 2 }, { "write", n_write, 2 }, { "modules", n_modules, 0 }, { "exports", n_exports, 1 },
        { "scan", n_scan, 3 }, { "call", n_call, 3 }, { "symbol", n_symbol, 1 }, { "backtrace", n_backtrace, 3 },
    };
    for (auto& e : t) JS_SetPropertyStr(c, n, e.name, JS_NewCFunction(c, e.fn, e.name, e.argc));
}

} // namespace instr
