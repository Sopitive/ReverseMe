"""Round-trip our own small functions only. Run with python3 tests/language_roundtrip/run.py."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

here = Path(__file__).resolve().parent
rm = here.parents[1] / 'build/reverseme'
out = Path(tempfile.mkdtemp(prefix='rm-language-'))
print('Artifacts', out, flush=True)
os.chdir(out)
(out / '.reverseme/annotations').mkdir(parents=True)
os.environ.update(REVERSEME_ROOT=str(out), REVERSEME_CACHE_DIR=str(out / 'cache'),
                  WINEDEBUG='-all', DOTNET_CLI_TELEMETRY_OPTOUT='1')
cc = 'x86_64-w64-mingw32-gcc'
link = ['-shared', '-nostdlib', '-Wl,--entry,0']
cases = {'price': 2, 'discount': 1, 'points': 1}
inputs = range(-8, 129)


def run(*args, check=True):
    p = subprocess.run(args, capture_output=True, text=True, timeout=90)
    if check and p.returncode:
        raise RuntimeError(f'{args}: {p.stderr} {p.stdout}')
    return p


def expected(fn, x):
    if fn == 'price':
        return x * 3 + x*x % 17
    if fn == 'discount':
        return x - 7 if x >= 50 else x
    return sum(i % 4 + 1 for i in range(x))


def decompile(dll, fn):
    # Only execute output for the fixed examples compiled by this harness.
    p = run(rm, 'func', dll, fn, '--dll', out / dll, '--compilable', check=False)
    name = f'{dll[:-4]}-{fn}'
    source = Path(name + '.c')
    source.write_text(p.stdout)
    Path(name + '.log').write_text(p.stderr)
    if p.returncode or not p.stdout.strip():
        return 'no C'
    args = ', '.join(f'int a{i+1}' for i in range(cases[fn]))
    if not re.search(rf'^int __fastcall {fn}\({args}\)$', p.stdout, re.M):
        return 'signature mismatch'
    calls = set(re.findall(r'\b(\w+)\s*\(', p.stdout.partition('{')[2]))
    intrinsics = {'_mm_setzero_si128', '_mm_cmpeq_epi32', '_mm_and_si128',
                  '_mm_sub_epi32', '_mm_add_epi32', '_mm_shuffle_epi32',
                  '_mm_cvtsi128_si32', '_MM_SHUFFLE'}
    if calls - {'if', 'for', 'while', 'return'} - intrinsics:
        return 'needs review'
    Path(name+'.def').write_text(f'EXPORTS\n{fn}\n')
    # Supply referenced constants directly from this fixture's read-only data.
    # The decompiler output itself stays untouched.
    header = Path(name+'.h')
    definitions = ['#include <emmintrin.h>']
    symbols = set(re.findall(r'\bxmmword_([0-9A-Fa-f]+)', p.stdout))
    if symbols:
        dump = run('x86_64-w64-mingw32-objdump', '-s', '-j', '.rdata', dll).stdout
        blocks = {int(addr, 16): bytes.fromhex(data) for addr, data in
                  re.findall(r'^\s*([0-9a-f]+) ((?:[0-9a-f]{8} ){4})', dump, re.M)}
        for sym in sorted(symbols):
            data = ','.join(map(str, blocks[int(sym, 16)]))
            definitions.append(f'_Alignas(16) static const unsigned char xmmword_{sym}[] = {{{data}}};')
    header.write_text('\n'.join(definitions)+'\n')
    p = run(cc, *link, '-O0', '-include', header, source, name+'.def', '-o', name+'.dll', check=False)
    if p.returncode:
        Path(name+'.log').write_text(p.stderr)
        return 'compile error'
    return name+'.dll'


def native():
    run(cc, here/'runner.c', '-o', 'runner.exe')
    Path('exports.def').write_text('EXPORTS\n'+'\n'.join(cases)+'\n')
    results = {}
    for lang in ('c', 'cpp', 'rust'):
        for opt in ((1, 2, '2scalar') if lang == 'rust' else (1, 2)):
            dll = f'{lang}{opt}.dll'
            if lang == 'rust':
                flags = ['-Cno-vectorize-loops'] if opt == '2scalar' else []
                run('rustc', '--target=x86_64-pc-windows-gnu', '--crate-type=lib', '--emit=obj',
                    '-Cpanic=abort', f'-Copt-level={str(opt)[0]}', *flags, here/'sample.rs', '-o', 'sample.o')
                run(cc, *link, 'sample.o', 'exports.def', '-o', dll)
            else:
                compiler = cc if lang == 'c' else 'x86_64-w64-mingw32-g++'
                run(compiler, *link, f'-O{opt}', here/f'sample.{lang}', '-o', dll)
            selected = ['points'] if opt == '2scalar' else cases
            results[dll] = {fn: decompile(dll, fn) for fn in selected}
    libs = list(results) + [d for row in results.values() for d in row.values() if d.endswith('.dll')]
    with tempfile.TemporaryDirectory(prefix='rm-roundtrip-wine-') as prefix:
        os.environ['WINEPREFIX'] = prefix
        try:
            raw = run('wine', 'runner.exe', *libs).stdout
        finally:
            run('wineserver', '-w', check=False)
    Path('observed.txt').write_text(raw)
    values = {}
    for line in raw.splitlines():
        lib, fn, x, y = line.split()
        values[lib, fn, int(x)] = int(y)
    failures = []
    for dll, row in results.items():
        for fn, rebuilt in row.items():
            baseline = [values[dll, fn, x] for x in inputs]
            if baseline != [expected(fn, x) for x in inputs]:
                raise ValueError(f'Original program disagrees with reference: {dll} {fn}')
            if rebuilt.endswith('.dll'):
                bad = [x for x in inputs if values[rebuilt, fn, x] != values[dll, fn, x]]
                row[fn] = f'wrong at {bad[0]}' if bad else 'pass'
            if row[fn] != 'pass':
                failures.append((dll, fn))
        print(dll, row, flush=True)
    return failures


def bytecode():
    run('javac', '-d', '.', here / 'Sample.java')
    run('python3', '-c', 'import py_compile,sys; py_compile.compile(sys.argv[1], "sample.pyc", doraise=True)', here/'sample.py')
    sdk = run('dotnet', '--version').stdout.strip().split('.')[0]
    Path('Sample.csproj').write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
        f'<TargetFramework>net{sdk}.0</TargetFramework><UseAppHost>false</UseAppHost>'
        '<NuGetAudit>false</NuGetAudit></PropertyGroup></Project>')
    Path('Sample.cs').write_text((here/'Sample.cs').read_text())
    run('dotnet', 'build', 'Sample.csproj', '-c', 'Release', '-o', 'managed')
    for file, cmd in [('Sample.class', ['java', '-cp', '.', 'Sample']),
                      ('sample.pyc', ['python3', 'sample.pyc']),
                      ('managed/Sample.dll', ['dotnet', 'managed/Sample.dll'])]:
        values = [int(s) for s in run(*cmd).stdout.splitlines()]
        if values != [v for x in inputs for v in (expected('discount', x), x*6+3, max(0, min(80, x)))]:
            raise ValueError(f'Unexpected original behavior: {file}')
        recovered = ''
        for method in ['discount', 'bill', 'tier']:
            snippet = run(rm, 'func', Path(file).name, method, '--dll', out/file).stdout
            if snippet != run(rm, 'func', file, method).stdout:
                raise ValueError(f'Direct file and --dll disagree: {file} {method}')
            recovered += snippet
        unsupported = run(rm, 'func', file, 'unsupported', check=False)
        if unsupported.returncode != 3 or unsupported.stdout or 'unsupported' not in unsupported.stderr:
            raise ValueError(f'Unexpected output for an unsupported method in {file}')
        Path(Path(file).name+'.txt').write_text(recovered)
        if file.endswith('.class'):
            Path('Recovered.java').write_text('class Recovered {\n' + recovered +
                'public static void main(String[] args) {for(int i=-8;i<=128;i++) {System.out.println(discount(i));System.out.println(bill(i,3));System.out.println(tier(i));}}}')
            run('javac', 'Recovered.java')
            rebuilt = run('java', '-cp', '.', 'Recovered')
        elif file.endswith('.dll'):
            Path('Sample.cs').write_text('class Recovered {\n' + recovered +
                'static void Main() {for(int i=-8;i<=128;i++) {System.Console.WriteLine(discount(i));System.Console.WriteLine(bill(i,3));System.Console.WriteLine(tier(i));}}}')
            run('dotnet', 'build', 'Sample.csproj', '-c', 'Release', '-o', 'rebuilt')
            rebuilt = run('dotnet', 'rebuilt/Sample.dll')
        else:
            Path('rebuilt.py').write_text(recovered+'\nfor i in range(-8,129): print(discount(i),bill(i,3),tier(i),sep="\\n")\n')
            rebuilt = run('python3', '-I', 'rebuilt.py')
        if [int(s) for s in rebuilt.stdout.splitlines()] != values:
            raise ValueError(f'Reconstructed function disagrees: {file}')
        print(file, 'pass', len(values), flush=True)
        truncated = Path('truncated'+Path(file).suffix)
        truncated.write_bytes(Path(file).read_bytes()[:24])
        bad = run(rm, 'func', truncated, 'discount', check=False)
        if bad.returncode <= 0 or 'Mach-O' in bad.stderr:
            raise ValueError(f'Unexpected handling of {truncated}: {bad.stderr}')
    listing = run(rm, 'cil', out/'managed/Sample.dll', '--method', 'discount').stdout
    Path('discount.il').write_text(listing)
    print(listing, flush=True)


if __name__ == '__main__':
    bytecode()
    failures = native()
    print('Unverified or failed:', failures)
    raise SystemExit(bool(failures))
