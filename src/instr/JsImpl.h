// instr/JsImpl.h — Js::Impl and helpers shared by Js.cpp and JsNative.cpp.
#pragma once
#include "instr/Js.h"
#include "quickjs.h"

#include <map>
#include <string>
#include <vector>

namespace instr {

struct Js::Impl {
    Target& tg;
    bool json;
    JSRuntime* rt = nullptr;
    JSContext* ctx = nullptr;
    JSValue dispatch = JS_UNDEFINED;                 // __dispatch(addr, isExit), set by the prelude
    std::vector<uint64_t> hooked;                    // breakpoint addresses of this script
    struct Timer { int id; double due; double every; JSValue fn; };
    std::vector<Timer> timers;
    int nextTimer = 1;
    bool exit = false;
    int code = 0;
    int errors = 0;
    long hitCount = 0; double hitUs = 0;                 // time spent in the JS dispatcher (REVERSEME_INSTR_STATS)
    Impl(Target& t, bool j) : tg(t), json(j) {}
    ~Impl();

    void fire(uint64_t addr, bool isExit, live::HookContext& c);   // a hit: run the JS dispatcher
    void report(const char* where);                                // print the pending exception
    static Impl* Of(JSContext* ctx) { return (Impl*)JS_GetContextOpaque(ctx); }
};

// BigInt / Number / "0x..." string -> uint64 (a negative Number wraps). false: JS exception pending.
bool ToU64(JSContext* ctx, JSValueConst v, uint64_t& out);
std::string ToStr(JSContext* ctx, JSValueConst v);
JSValue Throw(JSContext* ctx, const std::string& msg);
std::string JsonStr(const std::string& s);           // "..." with escapes
void InstallNative(Js::Impl& im);                    // the __n object (JsNative.cpp)
const char* const* PreludeParts();                   // the JavaScript prelude, NULL-terminated pieces

} // namespace instr
