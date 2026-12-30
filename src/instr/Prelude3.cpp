// instr/Prelude3.cpp — JavaScript prelude, part 3: console / send / timers, Interceptor,
// NativeFunction, the RM namespace; and the list of the parts (JsImpl.h: PreludeParts).
#include "instr/JsImpl.h"

namespace instr {
extern const char* const kPrelude1;
extern const char* const kPrelude2;
extern const char* const kPrelude3;
const char* const kPrelude3 = R"JS(
function __fmt(v) {
  if (typeof v === 'string') return v;
  if (v instanceof NativePointer) return v.toString();
  if (typeof v === 'bigint') return v.toString();
  if (v instanceof Error) return v.stack || String(v);
  if (v instanceof ArrayBuffer) return hexdump(v);
  try { return JSON.stringify(v, (k, x) => typeof x === 'bigint' ? x.toString() : x); } catch (e) { return String(v); }
}
function __log(level, a) {
  const text = a.map(__fmt).join(' ');
  if (__n.json) __n.out(JSON.stringify({ type: 'log', level, payload: text }));
  else __n.out(text);
}
const console = {
  log(...a) { __log('info', a); }, info(...a) { __log('info', a); }, debug(...a) { __log('debug', a); },
  warn(...a) { __log('warning', a); }, error(...a) { __log('error', a); },
};
function send(message, data) {
  if (__n.json) __n.out('{"type":"send","payload":' + JSON.stringify(message, (k, x) => typeof x === 'bigint' ? x.toString() : x) + '}');
  else __n.out(__fmt(message));
}
function recv(type, cb) { return { wait() {} }; }
const rpc = { exports: {} };
const Script = { runtime: 'QJS', evaluate: __unsupported('Script.evaluate') };
function setTimeout(fn, ms, ...a) { return __n.settimer(() => fn(...a), ms || 0, false); }
function setInterval(fn, ms, ...a) { return __n.settimer(() => fn(...a), ms || 0, true); }
function setImmediate(fn, ...a) { return __n.settimer(() => fn(...a), 0, false); }
const clearTimeout = id => __n.cleartimer(id), clearInterval = clearTimeout, clearImmediate = clearTimeout;

const __REGS = ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'rip', 'eflags'];
function __bits2d(b) { const d = new DataView(new ArrayBuffer(8)); d.setBigUint64(0, b, true); return d.getFloat64(0, true); }
function __d2bits(x) { const d = new DataView(new ArrayBuffer(8)); d.setFloat64(0, x, true); return d.getBigUint64(0, true); }
function __ctx() {
  const o = {};
  for (const r of __REGS) Object.defineProperty(o, r, { enumerable: true, get() { return ptr(__n.hreg(r)); }, set(v) { __n.hsetreg(r, __b(v)); } });
  for (let i = 0; i < 8; i++) Object.defineProperty(o, 'xmm' + i, { enumerable: true, get() { return __bits2d(__n.hreg('xmm' + i)); }, set(v) { __n.hsetreg('xmm' + i, __d2bits(v)); } });
  Object.defineProperty(o, 'pc', { get() { return o.rip; } });
  Object.defineProperty(o, 'sp', { get() { return o.rsp; } });
  return o;
}
function __args() {
  return new Proxy([], {
    get(t, k) { return typeof k === 'string' && /^\d+$/.test(k) ? ptr(__n.harg(+k)) : t[k]; },
    set(t, k, v) { if (typeof k === 'string' && /^\d+$/.test(k)) { __n.hsetarg(+k, __b(v)); return true; } t[k] = v; return true; },
  });
}
class __RetVal extends NativePointer {
  replace(v) { const b = __b(v); __n.hsetreg('rax', b); this.v = b; }
  replaceFloat(x) { __n.hsetreg('xmm0', __d2bits(x)); }
}

const __hooks = new Map(), __stacks = new Map();
let __lid = 0;
function __rehook(addr, h) { __n.unhook(addr); __n.hook(addr, h.exit); }
const Interceptor = {
  attach(target, cb) {
    const addr = __b(target);
    if (typeof cb === 'function') cb = { onEnter: cb };
    const L = { cb, id: ++__lid }, needExit = typeof cb.onLeave === 'function';
    let h = __hooks.get(addr);
    if (!h) { __n.hook(addr, needExit); h = { listeners: [L], exit: needExit }; __hooks.set(addr, h); }
    else { h.listeners.push(L); if (needExit && !h.exit) { h.exit = true; __rehook(addr, h); } }
    return { detach() {
      const hh = __hooks.get(addr); if (!hh) return;
      hh.listeners = hh.listeners.filter(x => x.id !== L.id);
      if (!hh.listeners.length) { __n.unhook(addr); __hooks.delete(addr); }
    } };
  },
  detachAll() { for (const a of Array.from(__hooks.keys())) { __n.unhook(a); __hooks.delete(a); } },
  replace: __unsupported('Interceptor.replace'), revert: __unsupported('Interceptor.revert'), flush() {},
};
function __dispatch(addr, isExit) {
  const h = __hooks.get(addr); if (!h) return;
  const info = JSON.parse(__n.hinfo()), th = info.thread; let err = null;
  if (!isExit) {
    const cx = __ctx(), args = __args();
    const thises = h.listeners.map(() => ({ context: cx, threadId: info.winThread || th, returnAddress: ptr(info.ret), depth: info.depth }));
    h.listeners.forEach((L, i) => { if (L.cb.onEnter) { try { L.cb.onEnter.call(thises[i], args); } catch (e) { err = err || e; } } });
    if (h.exit) { if (!__stacks.has(th)) __stacks.set(th, []); __stacks.get(th).push({ addr, thises }); }
  } else {
    const st = __stacks.get(th); let ent = null;
    if (st) { for (let i = st.length - 1; i >= 0; i--) if (st[i].addr === addr) { ent = st.splice(i, 1)[0]; break; } }
    const rv = new __RetVal(__n.hreg('rax'));
    h.listeners.forEach((L, i) => {
      if (!L.cb.onLeave) return;
      try { L.cb.onLeave.call(ent ? ent.thises[i] : { context: __ctx(), threadId: info.winThread || th, returnAddress: ptr(info.ret), depth: info.depth }, rv); } catch (e) { err = err || e; }
    });
  }
  if (err) throw err;
}

const __INT = { char: [8, 1], uchar: [8, 0], int8: [8, 1], uint8: [8, 0], int16: [16, 1], uint16: [16, 0], short: [16, 1], ushort: [16, 0],
                int: [32, 1], uint: [32, 0], int32: [32, 1], uint32: [32, 0], long: [32, 1], ulong: [32, 0], int64: [64, 1], uint64: [64, 0],
                size_t: [64, 0], ssize_t: [64, 1], pointer: [64, 0], bool: [8, 0] };
function __conv(type, a) { return type === 'bool' ? (a ? 1n : 0n) : __b(a); }
function __ret(type, rax, x0) {
  if (type === 'void') return undefined;
  if (type === 'pointer') return ptr(rax);
  if (type === 'bool') return (rax & 0xffn) !== 0n;
  if (type === 'double') return __bits2d(x0);
  if (type === 'float') { const d = new DataView(new ArrayBuffer(4)); d.setUint32(0, Number(x0 & 0xffffffffn), true); return d.getFloat32(0, true); }
  const t = __INT[type]; if (!t) throw new TypeError('unknown type ' + type);
  const v = t[1] ? BigInt.asIntN(t[0], rax) : BigInt.asUintN(t[0], rax);
  return t[0] === 64 ? v : Number(v);
}
function NativeFunction(address, retType, argTypes) {
  const addr = __b(address), kinds = argTypes.map(t => t === 'double' ? 'd' : t === 'float' ? 'f' : 'i').join('');
  const f = function (...args) {
    if (args.length !== argTypes.length) throw new TypeError('expected ' + argTypes.length + ' arguments, got ' + args.length);
    const vals = args.map((a, i) => kinds[i] === 'i' ? __conv(argTypes[i], a) : Number(a));
    const r = __n.call(addr, kinds, vals);
    return __ret(retType, r[0], r[1]);
  };
  f.address = ptr(addr);
  return f;
}
const NativeCallback = __unsupported('NativeCallback'), Stalker = { follow: __unsupported('Stalker') };

const RM = {
  name(a) { return __n.rmname(__b(a)) || null; },
  resolve(n) { return ptr(__n.rmresolve(n)); },
  func(a) { return __n.rmfunc(__b(a)); },
  proto(a) { return JSON.parse(__n.rmproto(__b(a))); },
  struct(a, type) { return JSON.parse(__n.rmstruct(__b(a), type), (k, v) => v && typeof v === 'object' ? ('$p' in v ? ptr(v.$p) : '$b' in v ? BigInt(v.$b) : v) : v); },
  setName(a, n) { __n.rmsetname(__b(a), n); },
  symbolize(a) { const s = JSON.parse(__n.symbol(__b(a))); return s ? s.text : ptr(a).toString(); },
  args() { return JSON.parse(__n.rmargs()); },
  ret() { return __n.rmret(); },
  skipExit() { __n.hskipexit(); },
  exit(code) { __n.exit(code || 0); },
};
)JS";

static const char* const kParts[] = { kPrelude1, kPrelude2, kPrelude3, nullptr };
const char* const* PreludeParts() { return kParts; }

} // namespace instr
