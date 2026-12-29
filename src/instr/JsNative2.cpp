// instr/JsNative2.cpp — `__n`: breakpoints and the hit being served, timers, output, and the
// ReverseMe static lookups (names, decompile, prototypes, user-type structs).
#include "instr/JsImpl.h"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace instr {

#define NFN(name) static JSValue n_##name(JSContext* c, JSValueConst, int argc, JSValueConst* argv)
#define IM Js::Impl& im = *Js::Impl::Of(c)
#define ARG_U64(var, i) uint64_t var = 0; if (argc <= (i) || !ToU64(c, argv[i], var)) return JS_EXCEPTION
#define CUR live::HookContext* h = im.tg.cur; if (!h) return Throw(c, "no hook is being served: this is only valid inside onEnter / onLeave")

static JSValue Big(JSContext* c, uint64_t v) { return JS_NewBigUint64(c, v); }
static JSValue Text(JSContext* c, const std::string& s) { return JS_NewStringLen(c, s.data(), s.size()); }

NFN(hook) {
    IM; ARG_U64(a, 0); bool wantExit = argc > 1 && JS_ToBool(c, argv[1]) > 0;
    live::HookFn en = [&im, a](live::HookContext& h) { im.fire(a, false, h); };
    live::HookFn ex = wantExit ? live::HookFn([&im, a](live::HookContext& h) { im.fire(a, true, h); }) : live::HookFn();
    std::string err;
    if (!im.tg.s.addBreakpoint(a, en, ex, err)) return Throw(c, "cannot hook " + Hex(a) + ": " + err);
    im.hooked.push_back(a);
    return JS_UNDEFINED;
}

NFN(unhook) {
    IM; ARG_U64(a, 0); (void)argc;
    im.tg.s.removeBreakpoint(a);
    for (size_t i = 0; i < im.hooked.size(); ++i) if (im.hooked[i] == a) { im.hooked.erase(im.hooked.begin() + i); break; }
    return JS_UNDEFINED;
}

static int RegIndex(const std::string& n) {
    for (int i = 0; i < (int)live::Reg::Count; ++i) if (n == live::RegName((live::Reg)i)) return i;
    return -1;
}

NFN(hreg) {
    IM; CUR; if (argc < 1) return JS_ThrowTypeError(c, "hreg(name)");
    int r = RegIndex(ToStr(c, argv[0])); if (r < 0) return Throw(c, "unknown register '" + ToStr(c, argv[0]) + "'");
    return Big(c, h->reg((live::Reg)r));
}

NFN(hsetreg) {
    IM; CUR; ARG_U64(v, 1); if (argc < 2) return JS_ThrowTypeError(c, "hsetreg(name, value)");
    std::string n = ToStr(c, argv[0]); int r = RegIndex(n); if (r < 0) return Throw(c, "unknown register '" + n + "'");
    if (!h->setReg((live::Reg)r, v)) return Throw(c, "register " + n + " cannot be changed");
    return JS_UNDEFINED;
}

NFN(harg) {
    IM; CUR; int32_t i = 0; if (argc < 1 || JS_ToInt32(c, &i, argv[0]) < 0) return JS_EXCEPTION;
    return Big(c, h->arg(i));
}

NFN(hsetarg) {
    IM; CUR; int32_t i = 0; if (argc < 2 || JS_ToInt32(c, &i, argv[0]) < 0) return JS_EXCEPTION;
    uint64_t v = 0; if (!ToU64(c, argv[1], v)) return JS_EXCEPTION;
    if (!h->setArg(i, v)) return Throw(c, "argument " + std::to_string(i) + " cannot be changed");
    return JS_UNDEFINED;
}

NFN(hinfo) {
    IM; CUR; (void)argc; (void)argv;
    char b[256];
    snprintf(b, sizeof b, "{\"exit\":%s,\"address\":\"0x%llx\",\"thread\":%llu,\"winThread\":%llu,\"depth\":%u,\"ret\":\"0x%llx\"}",
             h->isExit() ? "true" : "false", (unsigned long long)h->address(), (unsigned long long)h->threadId(),
             (unsigned long long)h->winThreadId(), h->depth(), (unsigned long long)h->returnAddress());
    return Text(c, b);
}

NFN(hactive) { IM; (void)argc; (void)argv; return JS_NewBool(c, im.tg.cur != nullptr); }
NFN(hskipexit) { IM; CUR; (void)argc; (void)argv; h->skipExit(); return JS_UNDEFINED; }

NFN(settimer) {
    IM; double ms = 0; int rep = 0;
    if (argc < 3 || !JS_IsFunction(c, argv[0]) || JS_ToFloat64(c, &ms, argv[1]) < 0) return JS_ThrowTypeError(c, "settimer(fn, ms, repeat)");
    rep = JS_ToBool(c, argv[2]) > 0;
    using namespace std::chrono; double now = duration<double, std::milli>(steady_clock::now().time_since_epoch()).count();
    if (ms < 1) ms = 1;
    im.timers.push_back({ im.nextTimer, now + ms, rep ? ms : 0.0, JS_DupValue(c, argv[0]) });
    return JS_NewInt32(c, im.nextTimer++);
}

NFN(cleartimer) {
    IM; int32_t id = 0; if (argc < 1 || JS_ToInt32(c, &id, argv[0]) < 0) return JS_EXCEPTION;
    for (size_t i = 0; i < im.timers.size(); ++i) if (im.timers[i].id == id) { JS_FreeValue(c, im.timers[i].fn); im.timers.erase(im.timers.begin() + i); break; }
    return JS_UNDEFINED;
}

NFN(exit) { IM; int32_t code = 0; if (argc > 0) JS_ToInt32(c, &code, argv[0]); im.exit = true; im.code = code; return JS_UNDEFINED; }

NFN(out) {
    IM; (void)im; if (argc < 1) return JS_UNDEFINED;
    std::string s = ToStr(c, argv[0]); fwrite(s.data(), 1, s.size(), stdout); fputc('\n', stdout); fflush(stdout);
    return JS_UNDEFINED;
}

void InstallNativeCore(Js::Impl& im, JSValue n);
void InstallNativeRm(Js::Impl& im, JSValue n);

void InstallNative(Js::Impl& im) {
    JSContext* c = im.ctx; JSValue n = JS_NewObject(c);
    struct { const char* name; JSCFunction* fn; int argc; } t[] = {
        { "hook", n_hook, 2 }, { "unhook", n_unhook, 1 }, { "hreg", n_hreg, 1 }, { "hsetreg", n_hsetreg, 2 },
        { "harg", n_harg, 1 }, { "hsetarg", n_hsetarg, 2 }, { "hinfo", n_hinfo, 0 }, { "hactive", n_hactive, 0 },
        { "hskipexit", n_hskipexit, 0 }, { "settimer", n_settimer, 3 }, { "cleartimer", n_cleartimer, 1 },
        { "exit", n_exit, 1 }, { "out", n_out, 1 },
    };
    for (auto& e : t) JS_SetPropertyStr(c, n, e.name, JS_NewCFunction(c, e.fn, e.name, e.argc));
    JS_SetPropertyStr(c, n, "json", JS_NewBool(c, im.json));
    JS_SetPropertyStr(c, n, "pid", JS_NewInt32(c, im.tg.s.pid()));
    InstallNativeCore(im, n);
    InstallNativeRm(im, n);
    JSValue g = JS_GetGlobalObject(c); JS_SetPropertyStr(c, g, "__n", n); JS_FreeValue(c, g);
}

} // namespace instr
