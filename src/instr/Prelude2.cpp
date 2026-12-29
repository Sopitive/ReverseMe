// instr/Prelude2.cpp — JavaScript prelude, part 2: Memory, Process, Module, DebugSymbol, Thread,
// hexdump, console, send() and timers.
namespace instr {
extern const char* const kPrelude2;
const char* const kPrelude2 = R"JS(
function __unsupported(what) {
  return function () { throw new Error(what + ' is not supported by reverseme instrument (see docs/INSTRUMENT.md)'); };
}
const Memory = {
  scanSync(address, size, pattern) {
    const r = JSON.parse(__n.scan(__b(address), __b(size), pattern));
    return r.hits.map(h => ({ address: ptr(h), size: r.size }));
  },
  scan(address, size, pattern, cb) {
    try {
      for (const m of Memory.scanSync(address, size, pattern)) {
        if (cb.onMatch && cb.onMatch(m.address, m.size) === 'stop') break;
      }
    } catch (e) { if (cb.onError) cb.onError(String(e)); return Promise.resolve(); }
    if (cb.onComplete) cb.onComplete();
    return Promise.resolve();
  },
  alloc(size) {
    const va = Module.getExportByName('kernel32.dll', 'VirtualAlloc');
    const p = new NativeFunction(va, 'pointer', ['pointer', 'uint64', 'uint', 'uint'])(NULL, Math.max(1, size), 0x3000, 0x40);
    if (p.isNull()) throw new Error('Memory.alloc: VirtualAlloc failed');
    return p;
  },
  allocUtf8String(s) { const u = __toUtf8(s), p = Memory.alloc(u.length + 1); p.writeUtf8String(s); return p; },
  allocUtf16String(s) { const p = Memory.alloc(s.length * 2 + 2); p.writeUtf16String(s); return p; },
  copy(dst, src, n) { ptr(dst).writeByteArray(ptr(src).readByteArray(n)); },
  dup(src, n) { const p = Memory.alloc(n); Memory.copy(p, src, n); return p; },
  protect: __unsupported('Memory.protect'),
};
for (const t of ['S8', 'U8', 'S16', 'U16', 'S32', 'U32', 'S64', 'U64', 'Float', 'Double', 'Pointer', 'CString', 'Utf8String', 'Utf16String', 'ByteArray']) {
  Memory['read' + t] = (p, n) => ptr(p)['read' + t](n);
  if (!['CString', 'Utf8String', 'Utf16String', 'ByteArray'].includes(t)) Memory['write' + t] = (p, v) => ptr(p)['write' + t](v);
}
Memory.writeUtf8String = (p, s) => ptr(p).writeUtf8String(s);
Memory.writeUtf16String = (p, s) => ptr(p).writeUtf16String(s);
Memory.writeByteArray = (p, a) => ptr(p).writeByteArray(a);

const __expCache = new Map();
function __exports(name) {
  const key = name.toLowerCase();
  if (!__expCache.has(key)) __expCache.set(key, JSON.parse(__n.exports(name)) || []);
  return __expCache.get(key);
}
class Module {
  constructor(o) { this.name = o.name; this.path = o.path; this.base = ptr(o.base); this.size = o.size; }
  findExportByName(n) { const e = __exports(this.name).find(x => x.name === n); return e ? ptr(e.address) : null; }
  getExportByName(n) { const p = this.findExportByName(n); if (!p) throw new Error("unable to find export '" + n + "' in " + this.name); return p; }
  enumerateExports() { return __exports(this.name).map(e => ({ type: e.function ? 'function' : 'variable', name: e.name, address: ptr(e.address) })); }
  enumerateSymbols() { return this.enumerateExports(); }
  enumerateRanges() { throw new Error('enumerateRanges is not supported by reverseme instrument'); }
  static __all() { return JSON.parse(__n.modules()).map(o => new Module(o)); }
  static findBaseAddress(n) { const m = Module.__all().find(x => x.name.toLowerCase() === n.toLowerCase()); return m ? m.base : null; }
  static getBaseAddress(n) { const p = Module.findBaseAddress(n); if (!p) throw new Error("unable to find module '" + n + "'"); return p; }
  static findExportByName(mod, n) {
    if (mod) { const m = Process.findModuleByName(mod); return m ? m.findExportByName(n) : null; }
    for (const m of Module.__all()) { const p = m.findExportByName(n); if (p) return p; }
    return null;
  }
  static getExportByName(mod, n) { const p = Module.findExportByName(mod, n); if (!p) throw new Error("unable to find export '" + n + "'"); return p; }
  static load() { throw new Error('Module.load is not supported by reverseme instrument'); }
}
const Process = {
  id: __n.pid, arch: 'x64', platform: 'windows', pointerSize: 8, pageSize: 4096,
  isDebuggerAttached() { return false; },
  enumerateModules() { return Module.__all(); },
  findModuleByName(n) { const l = n.toLowerCase(); return Module.__all().find(m => m.name.toLowerCase() === l) || null; },
  getModuleByName(n) { const m = Process.findModuleByName(n); if (!m) throw new Error("unable to find module '" + n + "'"); return m; },
  findModuleByAddress(a) { const v = __b(a); return Module.__all().find(m => v >= m.base.v && v < m.base.v + BigInt(m.size)) || null; },
  getModuleByAddress(a) { const m = Process.findModuleByAddress(a); if (!m) throw new Error('no module at ' + ptr(a)); return m; },
  getCurrentThreadId() { return JSON.parse(__n.hinfo()).winThread; },
  enumerateThreads: __unsupported('Process.enumerateThreads'),
  setExceptionHandler: __unsupported('Process.setExceptionHandler'),
};
const Backtracer = { ACCURATE: 'accurate', FUZZY: 'fuzzy' };
const Thread = {
  backtrace(context, backtracer) {
    const c = context || __ctx();
    return JSON.parse(__n.backtrace(__b(c.rsp), __b(c.rbp), backtracer !== 'fuzzy')).map(ptr);
  },
  sleep: __unsupported('Thread.sleep'),
};
const DebugSymbol = {
  fromAddress(a) {
    const s = JSON.parse(__n.symbol(__b(a))), p = ptr(a);
    return { address: p, name: s ? s.name || null : null, moduleName: s ? s.module : null, fileName: '', lineNumber: 0,
             toString() { return s ? s.text : p.toString(); } };
  },
  fromName(n) { return DebugSymbol.fromAddress(RM.resolve(n)); },
  getFunctionByName(n) { return RM.resolve(n); },
  findFunctionsNamed(n) { try { return [RM.resolve(n)]; } catch (e) { return []; } },
};
function hexdump(target, opts) {
  opts = opts || {};
  let u8, base = null;
  if (target instanceof ArrayBuffer) u8 = new Uint8Array(target);
  else if (target && target.buffer instanceof ArrayBuffer) u8 = new Uint8Array(target.buffer, target.byteOffset, target.byteLength);
  else { base = ptr(target); u8 = new Uint8Array(__n.read(base.v + BigInt(opts.offset || 0), opts.length === undefined ? 256 : opts.length)); }
  const len = Math.min(u8.length, opts.length === undefined ? u8.length : opts.length);
  const start = base ? base.v + BigInt(opts.offset || 0) : 0n;
  const lines = [];
  if (opts.header !== false) lines.push('           ' + Array.from({ length: 16 }, (_, i) => i.toString(16).toUpperCase().padStart(2, '0')).join(' ') + '  0123456789ABCDEF');
  for (let o = 0; o < len; o += 16) {
    const row = u8.subarray(o, Math.min(o + 16, len));
    const hex = Array.from(row, b => b.toString(16).padStart(2, '0')).join(' ').padEnd(47, ' ');
    const asc = Array.from(row, b => (b >= 32 && b < 127) ? String.fromCharCode(b) : '.').join('');
    lines.push((start + BigInt(o)).toString(16).padStart(8, '0') + '  ' + hex + '  ' + asc);
  }
  return lines.join('\n');
}
)JS";
} // namespace instr
