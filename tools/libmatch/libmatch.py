#!/usr/bin/env python3
"""libmatch -- compile the public source of the libraries inside a module and find their functions in it, byte for byte.

  libmatch.py --module <image> --tree <emit dir> [-j 8] [--only openssl102] [--list]
  libmatch.py --module <image> --tree <emit dir> --own havok=/my/havok [--flags havok="/O2 /GS- /DHK_X"]

--own NAME=PATH: your own copy of a library, for one with no published source (or instead of it). PATH is a .lib / .obj, or
a folder with source (every .c / .cpp in it is compiled; include folders are worked out from its #include lines) and / or
built .lib / .obj files (used as they are). Nothing in it is changed, copied into the tree or sent anywhere. --flags gives
the cl flags for its source instead of trying the usual ones (/I and /D go here too). Both can be repeated.

A statically linked library is somebody's published source built with a known compiler. For every library a recipe
(tools/sdk/recipes/*.json with a "detect" pattern) recognises by its version string: fetch that release (sha256 checked),
try the compilers the image's Rich header names and the usual flags on a few files, build everything with the winner, and
match each function against the image (match.py: every byte outside the relocation fields equal, and the addresses its
calls and data references give agree with every other match).

Writes <tree>/library/matches.jsonl: {va, lib, version, file, symbol, size, toolset, flags}. Standard library only."""
import argparse, glob, hashlib, json, os, re, shlex, shutil, struct, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', 'sdk')]
import match as mt
import rb_build, rb_fetch

USER_FLAGS = ['/O2', '/O2 /GS-', '/O2 /fp:fast /GS-', '/O2 /Gs0', '/O1', '/O1 /GS-']
SOURCE = ('.c', '.cpp', '.cc', '.cxx')

def say(s): print('[libmatch] ' + s, flush=True)

def recipes():
    for p in sorted(glob.glob(os.path.join(HERE, '..', 'sdk', 'recipes', '*.json'))):
        r = json.load(open(p))
        if r.get('detect'): yield r

def detect(data):
    """[(recipe, version)] of the libraries whose version string the image holds."""
    out = []
    for r in recipes():
        found = sorted({m.group(1).decode() for m in re.finditer(r['detect'].encode(), data)})
        out += [(r, v) for v in found]
    return out

def rich_builds(d):
    """compiler build -> objects it made (Rich header, C and C++ only)."""
    i = d.find(b'Rich', 0, 4096); out = {}
    if i < 0: return out
    key = struct.unpack_from('<I', d, i + 4)[0]; j = i - 8
    while j > 0:
        a, n = (x ^ key for x in struct.unpack_from('<II', d, j))
        if a == 0x536E6144 or (a == 0 and n == 0): break
        if a >> 16 in (260, 261, 264, 265): out[a & 0xFFFF] = out.get(a & 0xFFFF, 0) + n
        j -= 8
    return out

def toolsets(builds):
    """Installed toolsets for the image's compilers, the one that made the most objects first."""
    def name(b): return '14.0' if 23026 <= b < 25000 else '14.16' if 25000 <= b < 27500 else '14.29' if 27500 <= b < 30400 else None
    votes = {}
    for b, n in builds.items():
        if name(b): votes[name(b)] = votes.get(name(b), 0) + n
    have, missing = [], []
    for t in sorted(votes, key=votes.get, reverse=True):
        (have if os.path.isfile(os.path.join(rb_build.msvc_root(), t, 'bin', 'x64', 'cl.exe')) else missing).append(t)
    if not have and os.name == 'nt' and shutil.which('cl.exe'): have = ['PATH']   # a developer prompt's
    if missing and have != ['PATH']: say('compiler not installed: %s (tools/msvc)' % ', '.join(missing))
    return have

def minfo_sources(root, name):
    """The library's C files from OpenSSL's MINFO (mkfiles.pl)."""
    out, d = [], '.'
    for l in open(os.path.join(root, name), errors='replace'):
        k, _, v = l.partition('='); v = v.strip()
        if k == 'RELATIVE_DIRECTORY': d = v
        elif k == 'LIBOBJ' and d.split('/')[0] in ('crypto', 'ssl'):
            out += ['%s/%s.c' % (d, os.path.splitext(os.path.basename(o))[0]) for o in v.split()]
    return list(dict.fromkeys(out))

def prepare(rec, version):
    if version not in rec['versions'] and rec.get('url_template'):
        u = rec['url_template'].format(version=version)
        rec['versions'][version] = {'url': u, 'file': os.path.basename(u), 'strip': 1}
        say('%s %s: no checksum on record for this release' % (rec['title'], version))
    root = rb_fetch.fetch_source(rec, version); rb_fetch.run_prep(rec, version, root, None)
    if rec.get('sources_minfo') and not rec.get('sources_file'):
        rec['sources_file'] = 'rm_sources.list'
        open(os.path.join(root, 'rm_sources.list'), 'w').write('\n'.join(minfo_sources(root, rec['sources_minfo'])))
    return root, rb_build.resolve_sources(rec, root)

def build(rec, root, srcs, out, toolset, flags, jobs):
    first, *rest = shlex.split(flags, posix=os.name != 'nt') or ['/O2']
    shutil.rmtree(os.path.join(out, 'obj'), ignore_errors=True)   # (ours, in the cache: an object left by other flags is no result)
    objs, failed = rb_build.compile_all(rec, root, srcs, out, toolset, first.lstrip('/'), rest, jobs, None)
    return [f for s, o in sorted(objs.items()) for f in mt.read_coff(o, s)], failed

def unique(fns):
    """An inline or template function is in every object that uses it: once is enough."""
    seen, out = set(), []
    for f in fns:
        k = (f.key, f.code)
        if k not in seen: seen.add(k); out.append(f)
    return out

INCLUDE = re.compile(rb'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"\n]+)[>"]', re.M)

def folder(path):
    """(sources, headers, built objects) under a folder, relative to it."""
    src, hdr, built = [], [], []
    for d, dirs, files in os.walk(path):
        dirs[:] = sorted(x for x in dirs if not x.startswith('.'))
        for f in sorted(files):
            p = os.path.relpath(os.path.join(d, f), path).replace(os.sep, '/'); e = os.path.splitext(f)[1].lower()
            if e in SOURCE: src.append(p)
            elif e in ('.lib', '.obj'): built.append(p)
            elif e in ('.h', '.hpp', '.hh', '.hxx', '.inl', '.inc', '.ipp'): hdr.append(p)
    return src, hdr, built

def include_dirs(path, src, hdr, most=40):
    """The folders that make this source's own #include lines resolve, the most used first."""
    tails = {}
    for h in hdr + src: tails.setdefault(h.rsplit('/', 1)[-1].lower(), []).append(h)
    votes = {}
    for p in src + hdr:
        try: text = open(os.path.join(path, p), 'rb').read()
        except OSError: continue
        here = p.rpartition('/')[0]
        for m in set(INCLUDE.findall(text)):
            want = os.path.normpath(m.decode('latin1').replace('\\', '/')).replace(os.sep, '/').lower().lstrip('./')
            roots = [h[:len(h) - len(want)].rstrip('/') for h in tails.get(want.rsplit('/', 1)[-1], []) if ('/' + h.lower()).endswith('/' + want)]
            if here in roots: continue
            for r in roots: votes[r] = votes.get(r, 0) + 1.0 / len(roots)
    return sorted(votes, key=lambda r: (-votes[r], r))[:most] or ['.']

def user_library(lib, img, ts, starts, sizes, jobs):
    """Match a library from the user's own folder: built objects as they are, then its source. -> [(fn, toolset, flags, exact)]"""
    path = os.path.abspath(os.path.expanduser(lib['path'])); title = lib['lib']
    if os.path.isfile(path): src, hdr, built, path = [], [], [os.path.basename(path)], os.path.dirname(path)
    elif os.path.isdir(path): src, hdr, built = folder(path)
    else: say('%s: %s is not there' % (title, path)); return None
    say('%s: %d source files, %d built libraries / objects in %s' % (title, len(src), len(built), path))
    if not src and not built: say('%s: nothing to match: the folder has no .c / .cpp, .lib or .obj files' % title); return []
    fns, skipped = [], {}
    for b in built:
        full = os.path.join(path, b)
        if b.lower().endswith('.lib'): got, no = mt.read_archive(full, b)
        else:
            d = open(full, 'rb').read(); why = mt.unusable(d); got, no = ([], {why: 1}) if why else (mt.read_coff(None, b, d), {})
        fns += got
        for k, n in no.items(): skipped[k] = skipped.get(k, 0) + n
    skipped.pop('import stub', None); out = []
    for k, n in skipped.items(): say('%s: %d object(s) not usable: %s' % (title, n, k))
    if fns:
        fns = unique(fns); ok, st = mt.match(img, fns, starts, sizes)
        say('%s: %d of %d functions in the built files are identical' % (title, len(ok), len(fns)))
        out += [(f, '', 'as built', True) for f in ok]; done = {f.at for f in ok}
        out += [(f, '', 'as built', False, a) for a, f in st['near'].items() if a not in done]
    if not src: return out
    if not ts: say('%s: no compiler of this module is installed, so its source was not tried' % title); return out
    rec = {'name': 'user', 'includes': include_dirs(path, src, hdr), 'defines': ['NDEBUG', 'WIN32', '_WIN32', '_WIN64', '_CRT_SECURE_NO_WARNINGS'], 'cflags': ['/GF', '/Gy', '/EHsc', '/W0']}
    cache = os.path.join(rb_fetch.cache_root(), 'match', 'user-' + hashlib.sha1(path.encode()).hexdigest()[:12])
    say('%s: include folders: %s' % (title, ', '.join(rec['includes'][:6]) + (' and %d more' % (len(rec['includes']) - 6) if len(rec['includes']) > 6 else '')))
    sample = src[::max(1, len(src) // 60)]; best = None; compiled = 0
    for t in ts:
        for k, fl in enumerate([lib['flags']] if lib.get('flags', '').strip() else USER_FLAGS):
            fns, failed = build(rec, path, sample, os.path.join(cache, 'try-%s-%d' % (t, k)), t, fl, jobs); compiled = max(compiled, len(sample) - len(failed))
            fns = unique(fns); ok, _ = mt.match(img, fns, starts, sizes); n = sum(len(f.code) for f in ok if len(f.code) >= 64)
            say('%s: cl %s %s: %d of %d sample functions identical, %d of %d files compile' % (title, t, fl, len(ok), len(fns), len(sample) - len(failed), len(sample)))
            if best is None or n > best[0]: best = (n, t, fl)
            if not fns: break   # nothing compiles with this toolset: other optimisation flags will not change that
    if not compiled:
        why = []; rb_build.compile_all(rec, path, sample[:3], os.path.join(cache, 'why'), ts[0], 'O2', [], 1, why.append)
        say('%s: none of the sample files compile. The first errors:' % title)
        for w in why[:3]: say('  ' + w[:300])
        say('%s: give the missing /I and /D flags for this library' % title); return out
    if not best[0]: say('%s: nothing identical: another version of the library, or other flags' % title); return out
    _, t, fl = best; say('%s: building all %d files with cl %s %s' % (title, len(src), t, fl))
    fns, failed = build(rec, path, src, os.path.join(cache, 'full-%s' % t), t, fl, jobs); fns = unique(fns)
    ok, st = mt.match(img, fns, starts, sizes); have = {f[0].at for f in out if f[3]}
    say('%s: %d of %d functions identical (%d bytes)%s' % (title, len(ok), len(fns), sum(len(f.code) for f in ok), ', %d files did not compile' % len(failed) if failed else ''))
    out += [(f, t, fl, True) for f in ok if f.at not in have]; have |= {f.at for f in ok}
    out = [x for x in out if x[3] or x[4] not in have]
    out += [(f, t, fl, False, a) for a, f in st['near'].items() if a not in have and a not in {x[4] for x in out if not x[3]}]
    return out

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--module', required=True); ap.add_argument('--tree', required=True)
    ap.add_argument('-j', type=int, default=8); ap.add_argument('--only'); ap.add_argument('--list', action='store_true')
    ap.add_argument('--own', action='append', default=[], metavar='NAME=PATH'); ap.add_argument('--flags', action='append', default=[], metavar='NAME=FLAGS')
    ap.add_argument('--skip', action='append', default=[], metavar='NAME', help='do not use the published source of this library')
    ap.add_argument('--no-public', action='store_true', help='only --own')
    a = ap.parse_args(); t0 = time.time()
    img = mt.Image(a.module); libs = [(r, v) for r, v in detect(img.d) if not a.only or r['name'] == a.only]
    say('libraries with public source: ' + (', '.join('%s %s' % (r['title'], v) for r, v in libs) or 'none recognised'))
    if a.list: return
    for x in a.own + a.flags:
        if '=' not in x: sys.exit('libmatch: want NAME=..., got ' + x)
    flags = dict(x.split('=', 1) for x in a.flags); own = [{'lib': n, 'path': p, 'flags': flags.get(n, '')} for n, p in (x.split('=', 1) for x in a.own)]
    if a.no_public: libs = []
    skip = {x.lower() for x in a.skip} | {o['lib'].lower() for o in own}   # (the user's copy instead)
    libs = [(r, v) for r, v in libs if not skip & {r['title'].lower(), r.get('profile', r['name']).lower()}]
    if not libs and not own: return
    starts, sizes = set(), {}
    for l in open(os.path.join(a.tree, 'manifest.jsonl')): starts.add(int(json.loads(l)['rva'], 16))
    for p in ('build/rows.json', 'rows.json'):
        p = os.path.join(a.tree, p)
        if os.path.isfile(p):
            sizes = {int(r['va']) - img.base: r['orig'] for r in json.load(open(p))}; break
    ts = toolsets(rich_builds(img.d)); found = []
    if not ts and libs and not own: sys.exit('libmatch: none of the compilers this module was built with is installed')
    looked = set()
    for lib in own:
        got = user_library(lib, img, ts, starts, sizes, a.j)
        if got is None: continue
        looked.add(lib['lib'].lower())
        for f, t, fl, exact, *at in got:
            found.append({'va': '0x%X' % (img.base + (at[0] if at else f.at)), 'lib': lib['lib'], 'version': '', 'file': f.obj, 'symbol': f.name, 'size': len(f.code), 'toolset': t, 'flags': fl, 'exact': exact, 'own': True, 'also': f.also[:8] if exact else []})
    for rec, ver in libs if ts else []:
        looked.add(rec['title'].lower()); title = '%s %s' % (rec['title'], ver); say('%s: getting the source' % title)
        root, srcs = prepare(rec, ver)
        cache = os.path.join(rb_fetch.cache_root(), 'match', '%s-%s' % (rec['name'], ver))
        sample = srcs[::max(1, len(srcs) // 60)]; best = None
        for t in ts:
            for k, fl in enumerate(rec.get('match_flags') or ['/O2', '/O1']):
                fns, _ = build(rec, root, sample, os.path.join(cache, 'try-%s-%d' % (t, k)), t, fl, a.j)
                ok, _ = mt.match(img, fns, starts, sizes); n = sum(len(f.code) for f in ok if len(f.code) >= 64)
                say('%s: cl %s %s: %d of %d sample functions identical' % (title, t, fl, len(ok), len(fns)))
                if best is None or n > best[0]: best = (n, t, fl)
        if not best or not best[0]: say('%s: no compiler or flags reproduce it' % title); continue
        _, t, fl = best; say('%s: building all %d files with cl %s %s' % (title, len(srcs), t, fl))
        fns, failed = build(rec, root, srcs, os.path.join(cache, 'full-%s' % t), t, fl, a.j)
        ok, st = mt.match(img, fns, starts, sizes); near = st.pop('near')
        say('%s: %d functions identical (%d bytes), %d cross-checked by their references, %d more located with different bytes%s' % (
            title, len(ok), sum(len(f.code) for f in ok), st['cross_checked'], len(near), ', %d files did not compile' % len(failed) if failed else ''))
        for f in sorted(ok, key=lambda f: f.at):
            found.append({'va': '0x%X' % (img.base + f.at), 'lib': rec['title'], 'version': ver, 'file': f.obj, 'symbol': f.name, 'size': len(f.code), 'toolset': t, 'flags': fl, 'exact': True, 'also': f.also[:8]})
        for at, f in sorted(near.items()):
            found.append({'va': '0x%X' % (img.base + at), 'lib': rec['title'], 'version': ver, 'file': f.obj, 'symbol': f.name, 'size': len(f.code), 'toolset': t, 'flags': fl, 'exact': False})
    out = os.path.join(a.tree, 'library'); os.makedirs(out, exist_ok=True); p = os.path.join(out, 'matches.jsonl')
    # one entry per function, an exact one first; libraries this run did not look at keep what an earlier run found
    if os.path.isfile(p): found += [r for r in map(json.loads, open(p)) if r['lib'].lower() not in looked]
    found.sort(key=lambda r: (int(r['va'], 16), not r['exact'])); last = None; keep = []
    for r in found:
        if r['va'] != last: keep.append(r)
        last = r['va']
    found = keep
    with open(p + '.tmp', 'w') as f:
        for r in found: f.write(json.dumps(r) + '\n')
    os.replace(p + '.tmp', p); say('done: %d functions in %s (%ds)' % (sum(r['exact'] for r in found), p, time.time() - t0))

if __name__ == '__main__': main()
