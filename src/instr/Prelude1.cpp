// instr/Prelude1.cpp — JavaScript prelude, part 1: pointers, memory access, scanning.
// (Frida-compatible subset; docs/INSTRUMENT.md lists what is and is not supported.)
namespace instr {
extern const char* const kPrelude1;
const char* const kPrelude1 = R"JS(
function __b(x) {
  if (x instanceof NativePointer) return x.v;
  switch (typeof x) {
    case 'bigint': return BigInt.asUintN(64, x);
    case 'number':
      if (!Number.isInteger(x)) throw new TypeError('not an integer: ' + x);
      return BigInt.asUintN(64, BigInt(x));
    case 'string': return BigInt.asUintN(64, BigInt(x));
    case 'boolean': return x ? 1n : 0n;
    case 'undefined': return 0n;
  }
  if (x === null) return 0n;
  throw new TypeError('cannot convert to a pointer: ' + typeof x);
}
function __utf8(u8) {
  let s = '';
  for (let i = 0; i < u8.length;) {
    const c = u8[i++];
    if (c < 0x80) s += String.fromCharCode(c);
    else if (c >= 0xC0 && c < 0xE0 && i < u8.length) s += String.fromCharCode(((c & 0x1F) << 6) | (u8[i++] & 0x3F));
    else if (c >= 0xE0 && c < 0xF0 && i + 1 < u8.length) { s += String.fromCharCode(((c & 0x0F) << 12) | ((u8[i] & 0x3F) << 6) | (u8[i + 1] & 0x3F)); i += 2; }
    else if (c >= 0xF0 && i + 2 < u8.length) { const cp = ((c & 7) << 18) | ((u8[i] & 0x3F) << 12) | ((u8[i + 1] & 0x3F) << 6) | (u8[i + 2] & 0x3F); i += 3; s += String.fromCodePoint(cp); }
    else s += '�';
  }
  return s;
}
function __toUtf8(str) {
  const o = [];
  for (const ch of str) {
    const c = ch.codePointAt(0);
    if (c < 0x80) o.push(c);
    else if (c < 0x800) o.push(0xC0 | (c >> 6), 0x80 | (c & 0x3F));
    else if (c < 0x10000) o.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
    else o.push(0xF0 | (c >> 18), 0x80 | ((c >> 12) & 0x3F), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
  }
  return new Uint8Array(o);
}
function __cstr(addr, max) {
  const out = []; let a = addr;
  while (max < 0 || out.length < max) {
    let n = Math.min(256, 4096 - Number(a & 0xfffn));
    if (max >= 0) n = Math.min(n, max - out.length);
    const u = new Uint8Array(__n.read(a, n));
    for (let i = 0; i < n; i++) { if (u[i] === 0 && max < 0) return __utf8(out); out.push(u[i]); }
    a += BigInt(n);
    if (out.length > (1 << 20)) break;
  }
  return __utf8(out);
}
function __wstr(addr, max) {
  let s = '', a = addr;
  for (let k = 0; max < 0 || k < max; k++, a += 2n) {
    const c = new DataView(__n.read(a, 2)).getUint16(0, true);
    if (c === 0 && max < 0) break;
    s += String.fromCharCode(c);
    if (s.length > (1 << 19)) break;
  }
  return s;
}
class NativePointer {
  constructor(v) { this.v = __b(v); }
  isNull() { return this.v === 0n; }
  add(o) { return new NativePointer(this.v + __b(o)); }
  sub(o) { return new NativePointer(this.v - __b(o)); }
  and(o) { return new NativePointer(this.v & __b(o)); }
  or(o) { return new NativePointer(this.v | __b(o)); }
  xor(o) { return new NativePointer(this.v ^ __b(o)); }
  shr(n) { return new NativePointer(this.v >> BigInt(n)); }
  shl(n) { return new NativePointer(this.v << BigInt(n)); }
  not() { return new NativePointer(~this.v); }
  equals(o) { return this.v === __b(o); }
  compare(o) { const b = __b(o); return this.v < b ? -1 : this.v > b ? 1 : 0; }
  toInt32() { return Number(BigInt.asIntN(32, this.v)); }
  toUInt32() { return Number(BigInt.asUintN(32, this.v)); }
  toNumber() { return Number(this.v); }
  toString(radix) { return radix === 10 ? this.v.toString() : '0x' + this.v.toString(radix || 16); }
  toJSON() { return '0x' + this.v.toString(16); }
  readS8() { return new DataView(__n.read(this.v, 1)).getInt8(0); }
  readU8() { return new DataView(__n.read(this.v, 1)).getUint8(0); }
  readS16() { return new DataView(__n.read(this.v, 2)).getInt16(0, true); }
  readU16() { return new DataView(__n.read(this.v, 2)).getUint16(0, true); }
  readS32() { return new DataView(__n.read(this.v, 4)).getInt32(0, true); }
  readU32() { return new DataView(__n.read(this.v, 4)).getUint32(0, true); }
  readS64() { return new DataView(__n.read(this.v, 8)).getBigInt64(0, true); }
  readU64() { return new DataView(__n.read(this.v, 8)).getBigUint64(0, true); }
  readFloat() { return new DataView(__n.read(this.v, 4)).getFloat32(0, true); }
  readDouble() { return new DataView(__n.read(this.v, 8)).getFloat64(0, true); }
  readPointer() { return new NativePointer(new DataView(__n.read(this.v, 8)).getBigUint64(0, true)); }
  readShort() { return this.readS16(); } readUShort() { return this.readU16(); }
  readInt() { return this.readS32(); } readUInt() { return this.readU32(); }
  readLong() { return this.readS32(); } readULong() { return this.readU32(); }
  readCString(n) { return __cstr(this.v, n === undefined ? -1 : n); }
  readUtf8String(n) { return __cstr(this.v, n === undefined ? -1 : n); }
  readUtf16String(n) { return __wstr(this.v, n === undefined ? -1 : n); }
  readByteArray(n) { return __n.read(this.v, n); }
  writeS8(x) { const d = new DataView(new ArrayBuffer(1)); d.setInt8(0, x); __n.write(this.v, d.buffer); return this; }
  writeU8(x) { const d = new DataView(new ArrayBuffer(1)); d.setUint8(0, x); __n.write(this.v, d.buffer); return this; }
  writeS16(x) { const d = new DataView(new ArrayBuffer(2)); d.setInt16(0, x, true); __n.write(this.v, d.buffer); return this; }
  writeU16(x) { const d = new DataView(new ArrayBuffer(2)); d.setUint16(0, x, true); __n.write(this.v, d.buffer); return this; }
  writeS32(x) { const d = new DataView(new ArrayBuffer(4)); d.setInt32(0, x, true); __n.write(this.v, d.buffer); return this; }
  writeU32(x) { const d = new DataView(new ArrayBuffer(4)); d.setUint32(0, x, true); __n.write(this.v, d.buffer); return this; }
  writeS64(x) { const d = new DataView(new ArrayBuffer(8)); d.setBigInt64(0, BigInt.asIntN(64, BigInt(x)), true); __n.write(this.v, d.buffer); return this; }
  writeU64(x) { const d = new DataView(new ArrayBuffer(8)); d.setBigUint64(0, BigInt.asUintN(64, BigInt(x)), true); __n.write(this.v, d.buffer); return this; }
  writeFloat(x) { const d = new DataView(new ArrayBuffer(4)); d.setFloat32(0, x, true); __n.write(this.v, d.buffer); return this; }
  writeDouble(x) { const d = new DataView(new ArrayBuffer(8)); d.setFloat64(0, x, true); __n.write(this.v, d.buffer); return this; }
  writePointer(p) { return this.writeU64(__b(p)); }
  writeInt(x) { return this.writeS32(x); } writeUInt(x) { return this.writeU32(x); }
  writeUtf8String(s) { const u = __toUtf8(s), b = new Uint8Array(u.length + 1); b.set(u); __n.write(this.v, b.buffer); return this; }
  writeUtf16String(s) { const b = new DataView(new ArrayBuffer(s.length * 2 + 2)); for (let i = 0; i < s.length; i++) b.setUint16(i * 2, s.charCodeAt(i), true); __n.write(this.v, b.buffer); return this; }
  writeByteArray(a) {
    const u = a instanceof ArrayBuffer ? new Uint8Array(a) : new Uint8Array(a.buffer ? a.buffer.slice(a.byteOffset, a.byteOffset + a.byteLength) : a);
    __n.write(this.v, u.buffer.byteLength === u.length ? u.buffer : u.slice().buffer); return this;
  }
}
function ptr(v) { return new NativePointer(v === undefined ? 0 : v); }
const NULL = new NativePointer(0);
)JS";
} // namespace instr
