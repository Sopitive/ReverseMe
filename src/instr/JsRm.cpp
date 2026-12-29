// instr/JsRm.cpp — `__n` ReverseMe lookups: names, static decompile, prototypes, user-type structs,
// and the decoded arguments / return value of the hit being served.
#include "instr/JsImpl.h"

#include <cmath>
#include <cstdio>
#include <cstring>

namespace instr {

#define NFN(name) static JSValue n_##name(JSContext* c, JSValueConst, int argc, JSValueConst* argv)
#define IM Js::Impl& im = *Js::Impl::Of(c)
#define ARG_U64(var, i) uint64_t var = 0; if (argc <= (i) || !ToU64(c, argv[i], var)) return JS_EXCEPTION

static JSValue Text(JSContext* c, const std::string& s) { return JS_NewStringLen(c, s.data(), s.size()); }

NFN(rmname) { IM; ARG_U64(a, 0); (void)argc; return Text(c, im.tg.nameAt(a)); }

NFN(rmresolve) {
    IM; if (argc < 1) return JS_ThrowTypeError(c, "resolve(name)");
    uint64_t a = 0; std::string err;
    if (!im.tg.resolve(ToStr(c, argv[0]), a, err)) return Throw(c, err);
    return JS_NewBigUint64(c, a);
}

NFN(rmfunc) {
    IM; ARG_U64(a, 0); (void)argc; std::string out, err;
    if (!im.tg.decompile(a, out, err)) return Throw(c, err);
    return Text(c, out);
}

NFN(rmsetname) {
    IM; ARG_U64(a, 0); if (argc < 2) return JS_ThrowTypeError(c, "setName(addr, name)");
    std::string err; if (!im.tg.setName(a, ToStr(c, argv[1]), err)) return Throw(c, err);
    return JS_UNDEFINED;
}

static std::string CTypeJson(const CType& t) {
    return "{\"text\":" + JsonStr(t.text) + ",\"base\":" + JsonStr(t.base) + ",\"ptr\":" + std::to_string(t.ptr) + ",\"size\":" +
           std::to_string(t.size) + ",\"float\":" + (t.isFloat ? "true" : "false") + ",\"signed\":" + (t.isSigned ? "true" : "false") +
           ",\"void\":" + (t.isVoid ? "true" : "false") + "}";
}

NFN(rmproto) {
    IM; ARG_U64(a, 0); (void)argc;
    const Proto& p = im.tg.proto(a);
    if (!p.ok) return Text(c, "null");
    std::string o = "{\"text\":" + JsonStr(p.text) + ",\"name\":" + JsonStr(p.name) + ",\"ret\":" + CTypeJson(p.ret) +
                    ",\"variadic\":" + (p.variadic ? "true" : "false") + ",\"params\":[";
    for (size_t i = 0; i < p.params.size(); ++i) o += std::string(i ? "," : "") + "{\"name\":" + JsonStr(p.params[i].name) + ",\"type\":" + CTypeJson(p.params[i].ty) + "}";
    return Text(c, o + "]}");
}

// ---- user-type structs as JSON: pointers {"$p":"0x.."}, 64-bit ints {"$b":"dec"}, char arrays strings

static std::string Elem(Target& tg, const Field& f, const uint8_t* b, int depth);

// the fields of si decoded from img (one struct value's bytes)
static std::string StructBytesJson(Target& tg, const StructInfo& si, const uint8_t* img, int depth) {
    std::string o = "{";
    for (size_t i = 0; i < si.fields.size(); ++i) {
        const Field& f = si.fields[i]; uint32_t n = f.count();
        if (f.off + (uint64_t)f.elemSize * n > si.size) continue;
        std::string v;
        if (!f.dims.empty() && !f.ty.ptr && f.ty.size == 1 && !f.ty.isStruct && !f.ty.isFloat) {
            size_t l = strnlen((const char*)img + f.off, n); v = JsonStr(std::string((const char*)img + f.off, l));
        } else if (f.dims.empty()) v = Elem(tg, f, img + f.off, depth);
        else { v = "["; for (uint32_t k = 0; k < n && k < 256; ++k) v += std::string(k ? "," : "") + Elem(tg, f, img + f.off + (size_t)k * f.elemSize, depth); v += "]"; }
        o += std::string(i ? "," : "") + JsonStr(f.name) + ":" + v;
    }
    return o + "}";
}

static std::string StructJson(Target& tg, const StructInfo& si, uint64_t addr) {
    std::vector<uint8_t> img(si.size);
    if (!si.size || si.size > (1u << 20) || !tg.read(addr, img.data(), img.size())) return "null";
    return StructBytesJson(tg, si, img.data(), 0);
}

static std::string Elem(Target& tg, const Field& f, const uint8_t* b, int depth) {
    char s[64]; uint64_t u = 0; memcpy(&u, b, f.elemSize < 8 ? f.elemSize : 8);
    if (f.ty.ptr) { snprintf(s, sizeof s, "{\"$p\":\"0x%llx\"}", (unsigned long long)u); return s; }
    if (f.ty.isStruct) {
        StructInfo sub; std::string err;
        return depth < 3 && tg.structInfo(f.ty.base, nullptr, sub, err) ? StructBytesJson(tg, sub, b, depth + 1) : "null";
    }
    if (f.ty.isFloat) {
        double d; if (f.elemSize == 4) { float x; memcpy(&x, b, 4); d = x; } else memcpy(&d, b, 8);
        if (!std::isfinite(d)) return "null";
        snprintf(s, sizeof s, "%.17g", d); return s;
    }
    int sh = 64 - 8 * (f.elemSize ? f.elemSize : 8);
    if (f.elemSize == 8) {
        if (f.ty.isSigned && (int64_t)u < 0) { snprintf(s, sizeof s, "{\"$b\":\"%lld\"}", (long long)u); return s; }
        if (u > (1ull << 53)) { snprintf(s, sizeof s, "{\"$b\":\"%llu\"}", (unsigned long long)u); return s; }
        snprintf(s, sizeof s, "%llu", (unsigned long long)u); return s;
    }
    if (f.ty.isSigned) snprintf(s, sizeof s, "%lld", (long long)(((int64_t)(u << sh)) >> sh));
    else snprintf(s, sizeof s, "%llu", (unsigned long long)u);
    return s;
}

NFN(rmstruct) {
    IM; ARG_U64(a, 0); if (argc < 2) return JS_ThrowTypeError(c, "struct(addr, type)");
    StructInfo si; std::string err, type = ToStr(c, argv[1]);
    if (!im.tg.structInfo(type, nullptr, si, err)) return Throw(c, "no user type '" + type + "'" + (err.empty() ? "" : ": " + err));
    std::string j = StructJson(im.tg, si, a);
    if (j == "null") return Throw(c, "access violation reading " + Hex(a) + " (" + std::to_string(si.size) + " bytes)");
    return Text(c, j);
}

// the hit being served as an ArgSource (entry: arguments; exit: the return value)
struct HitArgs : ArgSource {
    live::HookContext& h;
    explicit HitArgs(live::HookContext& x) : h(x) {}
    uint64_t gpr(int i) override { return h.arg(i); }
    uint64_t xmm(int i) override { return h.reg((live::Reg)((int)live::Reg::Xmm0 + i)); }
    uint64_t stack(int i) override { return h.arg(i); }
};

NFN(rmargs) {
    IM; (void)argc; (void)argv; live::HookContext* h = im.tg.cur;
    if (!h) return Throw(c, "args are only available inside a hook");
    const Proto& p = im.tg.proto(h->address());
    HitArgs src(*h); std::string o = "[";
    for (size_t i = 0; p.ok && i < p.params.size(); ++i)
        o += std::string(i ? "," : "") + JsonStr(FormatValue(im.tg, p.params[i].ty, ArgBits(src, p.params[i].ty, (int)i)));
    return Text(c, o + "]");
}

NFN(rmret) {
    IM; (void)argc; (void)argv; live::HookContext* h = im.tg.cur;
    if (!h) return Throw(c, "the return value is only available inside onLeave");
    const Proto& p = im.tg.proto(h->address());
    if (!p.ok || p.ret.isVoid) return Text(c, "");
    return Text(c, FormatValue(im.tg, p.ret, p.ret.isFloat && !p.ret.ptr ? h->returnXmm0() : h->returnValue()));
}

void InstallNativeRm(Js::Impl& im, JSValue n) {
    JSContext* c = im.ctx;
    struct { const char* name; JSCFunction* fn; int argc; } t[] = {
        { "rmname", n_rmname, 1 }, { "rmresolve", n_rmresolve, 1 }, { "rmfunc", n_rmfunc, 1 }, { "rmsetname", n_rmsetname, 2 },
        { "rmproto", n_rmproto, 1 }, { "rmstruct", n_rmstruct, 2 }, { "rmargs", n_rmargs, 0 }, { "rmret", n_rmret, 0 },
    };
    for (auto& e : t) JS_SetPropertyStr(c, n, e.name, JS_NewCFunction(c, e.fn, e.name, e.argc));
}

} // namespace instr
