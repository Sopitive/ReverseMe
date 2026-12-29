// instr/Js.cpp — the QuickJS context, hit dispatch, timers and the run loop (Js.h).
#include "instr/JsImpl.h"

#include <chrono>
#include <cstdio>
#include <cstring>

namespace instr {

bool ToU64(JSContext* ctx, JSValueConst v, uint64_t& out) {
    if (JS_IsBigInt(v)) return JS_ToBigUint64(ctx, &out, v) == 0;
    if (JS_IsString(v)) {
        std::string s = ToStr(ctx, v); char* e = nullptr;
        out = strtoull(s.c_str(), &e, 0);
        if (s.empty() || *e) { Throw(ctx, "not an address: '" + s + "'"); return false; }
        return true;
    }
    int64_t i = 0;
    if (JS_ToInt64Ext(ctx, &i, v) < 0) return false;
    out = (uint64_t)i; return true;
}

std::string ToStr(JSContext* ctx, JSValueConst v) {
    size_t n = 0; const char* s = JS_ToCStringLen(ctx, &n, v);
    if (!s) return std::string();
    std::string o(s, n); JS_FreeCString(ctx, s); return o;
}

JSValue Throw(JSContext* ctx, const std::string& msg) { return JS_ThrowInternalError(ctx, "%s", msg.c_str()); }

std::string JsonStr(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o + "\"";
}

static double NowMs() {
    using namespace std::chrono;
    return duration<double, std::milli>(steady_clock::now().time_since_epoch()).count();
}

void Js::Impl::report(const char* where) {
    JSValue ex = JS_GetException(ctx);
    std::string msg = ToStr(ctx, ex);
    JSValue st = JS_GetPropertyStr(ctx, ex, "stack");
    std::string stack = JS_IsUndefined(st) ? std::string() : ToStr(ctx, st);
    JS_FreeValue(ctx, st); JS_FreeValue(ctx, ex);
    ++errors;
    if (errors <= 10) {
        if (json) printf("{\"type\":\"error\",\"where\":%s,\"description\":%s,\"stack\":%s}\n", JsonStr(where).c_str(), JsonStr(msg).c_str(), JsonStr(stack).c_str());
        else fprintf(stderr, "[instrument] %s: %s\n%s%s", where, msg.c_str(), stack.c_str(), stack.empty() || stack.back() == '\n' ? "" : "\n");
        fflush(stdout); fflush(stderr);
        if (errors == 10) fprintf(stderr, "[instrument] more than 10 script errors; the rest are not printed\n");
    }
}

void Js::Impl::fire(uint64_t addr, bool isExit, live::HookContext& c) {
    tg.cur = &c;
    double t0 = NowMs();
    JSValue argv[2] = { JS_NewBigUint64(ctx, addr), JS_NewBool(ctx, isExit) };
    JSValue r = JS_Call(ctx, dispatch, JS_UNDEFINED, 2, argv);
    if (JS_IsException(r)) report(isExit ? "onLeave" : "onEnter");
    JS_FreeValue(ctx, r); JS_FreeValue(ctx, argv[0]); JS_FreeValue(ctx, argv[1]);
    tg.cur = nullptr;
    ++hitCount; hitUs += (NowMs() - t0) * 1000.0;
}

Js::Impl::~Impl() {
    if (ctx) {
        for (auto& t : timers) JS_FreeValue(ctx, t.fn);
        JS_FreeValue(ctx, dispatch);
        JS_FreeContext(ctx);
    }
    if (rt) JS_FreeRuntime(rt);
}

Js::Js(Target& tg, bool json) : p(new Impl(tg, json)) {
    p->rt = JS_NewRuntime();
    JS_SetMemoryLimit(p->rt, (size_t)512 << 20);
    p->ctx = JS_NewContext(p->rt);
    JS_SetContextOpaque(p->ctx, p.get());
    InstallNative(*p);
    for (const char* const* part = PreludeParts(); *part; ++part) {}
    std::string src;
    for (const char* const* part = PreludeParts(); *part; ++part) src += *part;
    JSValue r = JS_Eval(p->ctx, src.data(), src.size(), "<prelude>", JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(r)) p->report("prelude");
    JS_FreeValue(p->ctx, r);
    JSValue g = JS_GetGlobalObject(p->ctx);
    p->dispatch = JS_GetPropertyStr(p->ctx, g, "__dispatch");
    JS_FreeValue(p->ctx, g);
}

Js::~Js() { detachAll(); }

bool Js::eval(const std::string& src, const std::string& filename, std::string& err) {
    JSValue r = JS_Eval(p->ctx, src.data(), src.size(), filename.c_str(), JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(r)) {
        JSValue ex = JS_GetException(p->ctx);
        err = ToStr(p->ctx, ex);
        JSValue st = JS_GetPropertyStr(p->ctx, ex, "stack");
        if (!JS_IsUndefined(st)) err += "\n" + ToStr(p->ctx, st);
        JS_FreeValue(p->ctx, st); JS_FreeValue(p->ctx, ex);
        return false;
    }
    JS_FreeValue(p->ctx, r);
    return true;
}

void Js::detachAll() {
    if (!p) return;
    for (uint64_t a : p->hooked) p->tg.s.removeBreakpoint(a);
    p->hooked.clear();
}

bool Js::exitRequested() const { return p->exit; }
int Js::hookErrors() const { return p->errors; }

static void RunJobs(Js::Impl& im) {
    JSContext* c;
    while (JS_IsJobPending(im.rt)) { int r = JS_ExecutePendingJob(im.rt, &c); if (r < 0) im.report("promise job"); if (r <= 0) break; }
}

int Js::run(int timeoutSec, volatile int* stop) {
    Impl& im = *p; double end = timeoutSec > 0 ? NowMs() + timeoutSec * 1000.0 : 0;
    RunJobs(im);
    while (!im.exit && !(stop && *stop) && (end == 0 || NowMs() < end)) {
        int wait = 50;
        for (auto& t : im.timers) { double d = t.due - NowMs(); if (d < wait) wait = d < 0 ? 0 : (int)d; }
        int n = im.tg.s.poll(wait);
        if (n < 0) { fprintf(stderr, "[instrument] the debugger session ended (the process exited?)\n"); break; }
        RunJobs(im);
        double now = NowMs();
        for (size_t i = 0; i < im.timers.size() && !im.exit; ++i) {
            if (im.timers[i].due > now) continue;
            Impl::Timer t = im.timers[i];
            if (t.every > 0) im.timers[i].due = now + t.every; else im.timers.erase(im.timers.begin() + i--);
            JSValue r = JS_Call(im.ctx, t.fn, JS_UNDEFINED, 0, nullptr);
            if (JS_IsException(r)) im.report("timer");
            JS_FreeValue(im.ctx, r);
            if (t.every <= 0) JS_FreeValue(im.ctx, t.fn);
            RunJobs(im);
        }
    }
    if (getenv("REVERSEME_INSTR_STATS") && im.hitCount)
        fprintf(stderr, "[instrument] %ld hook callback(s), %.1f us each in the script (the ptrace round trip is extra, see `help instrument`)\n", im.hitCount, im.hitUs / im.hitCount);
    return im.code;
}

} // namespace instr
