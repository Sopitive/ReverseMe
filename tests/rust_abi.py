#!/usr/bin/env python3
# rust_abi.py <reverseme> <work dir> <target> [rustc option...]: Rust in the decompiler. Which functions return two words is compared with the
# compiler's own intermediate code, and what is printed for them with the source.
import os, re, subprocess, sys
B, W, T, X = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
SRC = r'''use std::hint::black_box as bb;
#[inline(never)] pub fn find_byte(v: &[u8], b: u8) -> Option<usize> { for (i, x) in v.iter().enumerate() { if *x == b { return Some(i); } } None }
#[inline(never)] pub fn checked_div(a: u32, b: u32) -> Result<u32, u32> { if b == 0 { Err(a) } else { Ok(a / b) } }
#[inline(never)] pub fn tail(v: &[u32], n: usize) -> &[u32] { &v[n..] }
#[inline(never)] pub fn half(x: u32) -> (u32, bool) { (x / 2, x & 1 != 0) }
#[inline(never)] pub fn plain(x: u64) -> u64 { bb(x) * 3 }
#[inline(never)] pub fn silent(x: &mut u64, y: u64) { *x = bb(y) / 3; }
#[inline(never)] pub fn use_opt(v: &[u8]) -> usize { match find_byte(v, bb(7)) { Some(i) => i + 10, None => 99 } }
#[inline(never)] pub fn use_res(a: u32, b: u32) -> u32 { match checked_div(bb(a), bb(b)) { Ok(v) => v + 1, Err(e) => e * 2 } }
#[inline(never)] pub fn use_half(x: u32) -> u32 { let (h, o) = half(x); if o { h + 1000 } else { h } }
#[inline(never)] pub fn use_tail(v: &[u32], n: usize) -> usize { let t = tail(v, n); t.len() + t[0] as usize }
#[inline(never)] pub fn message(n: usize) { if n > 90 { panic!("too many: {n}, at most {}", 90) } }
#[inline(never)] pub fn fixed(n: usize) { if n > 91 { panic!("a fixed message") } }
#[inline(never)] pub fn takes(s: &str) -> usize { bb(s).len() }
#[inline(never)] pub fn gives() -> usize { takes("no terminator") + takes("another") }
pub trait Named { fn name(&self) -> &str; }
pub struct A; impl Named for A { #[inline(never)] fn name(&self) -> &str { "only through a table" } }
fn main() {
    let n = std::env::args().count(); let mut z = 0; silent(&mut z, n as u64); let d: Box<dyn Named> = bb(Box::new(A));
    println!("{} {} {} {} {} {} {}", use_opt(&[1, 2, n as u8]), use_res(bb(9), n as u32), use_half(n as u32), use_tail(&[1, 2, 3], n), plain(z), gives(), d.name());
    message(n); fixed(n);
}
'''
src = W + '/abi.rs'; exe = W + '/abi.exe'; open(src, 'w').write(SRC)
r = subprocess.run(['rustc', '--edition', '2021', '--target', T, '-C', 'opt-level=2', '-C', 'codegen-units=1', '-C', 'debuginfo=0', '--emit=link=' + exe, '--emit=llvm-ir=' + W + '/abi.ll', *X, src], capture_output=True, text=True)
if r.returncode: print('skip  %s: no program built (%s)' % (T, r.stderr.strip().split('\n')[0][:100])); sys.exit(0)
ir = dict((m[2], bool(re.search(r'\{ (?:ptr|i\d+), (?:ptr|i\d+) \} *$', m[1]))) for m in re.finditer(r'^define ([^@\n]*)@"?([^"(\s]+)"?\(', open(W + '/abi.ll').read(), re.M))
sym = subprocess.run(['nm', exe], capture_output=True, text=True).stdout
base = int(re.search(r'ImageBase\s+([0-9a-f]+)', subprocess.run(['llvm-objdump', '-p', exe], capture_output=True, text=True).stdout)[1], 16)
at = {p[2]: int(p[0], 16) - base for p in (l.split(' ') for l in sym.split('\n')) if len(p) == 3 and p[1] in 'tT' and p[2] in ir}
if not at: print('skip  %s: no symbols' % T); sys.exit(0)
own = {n: next(s for s in at if re.search(r'\d%s(?:$|[^a-z_0-9])' % n, s)) for n in re.findall(r'pub fn (\w+)', SRC)} | {'name': next(s for s in at if s.endswith('4name'))}
env = dict(os.environ, REVERSEME_ANNOT_DIR=W + '/annot'); text = {}
for n, s in own.items(): text[n] = subprocess.run([B, 'func', 'abi.exe', '0x%X' % at[s], '--dll', exe], capture_output=True, text=True, env=env).stdout
two = {n for n in own if ir[own[n]]}; shown = {n for n in own if '__results(' in text[n]}
assert two == shown, ('two words', two, 'printed', shown); assert {'find_byte', 'checked_div', 'tail', 'half', 'name'} == two, two
def has(n, *res):
    for p in res: assert re.search(p, text[n]), (n, p, text[n])
has('use_opt', r'__result\(2\)', r'0x63|99'); has('use_res', r'__result\(2\)'); has('use_half', r'__result\(2\) & 1', r'0x3E8|1000'); has('use_tail', r'__result\(2\)')
has('checked_div', r'__results\(1, a1\)', r'__results\(0, a1 / a2\)'); has('name', r'__results\("only through a table", (?:20|0x14)\)')
line = lambda s: next(i for i, l in enumerate(SRC.split('\n'), 1) if s in l)
has('message', r'"too many: \{\}, at most (?:90|\{\})"', r'"abi\.rs:%d:\d+"' % line('fn message')); has('fixed', r'\("a fixed message", ', r'"abi\.rs:%d:\d+"' % line('fn fixed')); has('gives', r'\("no terminator", (?:13|0xD)\)', r'\("another", 7\)')
c = subprocess.run([B, 'func', 'abi.exe', '0x%X' % at[own['use_opt']], '--dll', exe, '--compilable'], capture_output=True, text=True, env=env).stdout
assert '__result' not in c, c
print('ok    %s: decompiler: %d functions return two words, as the compiler says; texts, format strings, panic places' % (T, len(two)))
