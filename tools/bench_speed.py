#!/usr/bin/env python3
"""How fast ReverseMe decompiles: bench_speed.py <reverseme> <program.exe> [--jobs N] [--sample K]

Everything starts empty (own home folder, no index, no cache, no names), as for a program it has never seen. One run
decompiles the program with N worker processes (default: ReverseMe's own default) and gives the whole time, loading and
indexing included. The time of a single function comes from the same run's status.jsonl. Nothing outside a temporary
folder is written."""
import argparse, json, os, shutil, statistics, subprocess, sys, tempfile, time

a = argparse.ArgumentParser(); a.add_argument('exe'); a.add_argument('program'); a.add_argument('--jobs'); a.add_argument('--sample'); a.add_argument('--dir')
o = a.parse_args(); exe, prog = os.path.abspath(o.exe), os.path.abspath(o.program); name = os.path.basename(prog)
w = tempfile.mkdtemp(prefix='rmspeed', dir=o.dir)
try:
    env = {k: v for k, v in os.environ.items() if not k.startswith('REVERSEME_')}
    env.update(HOME=w, XDG_CACHE_HOME=w + '/cache', REVERSEME_ROOT=w, REVERSEME_NO_PREFETCH='1', REVERSEME_DLL_ROOTS=os.path.dirname(prog))
    cmd = [exe, 'decompile-all', name, '--out', w + '/out'] + (['--jobs', o.jobs] if o.jobs else []) + (['--sample', o.sample] if o.sample else [])
    t = time.time(); r = subprocess.run(cmd, env=env, cwd=w, capture_output=True, text=True, errors='replace'); t = time.time() - t
    if not os.path.exists(w + '/out/status.jsonl'): sys.exit(r.stderr[-2000:] or 'nothing was decompiled')
    rows = [json.loads(l) for l in open(w + '/out/status.jsonl')]; ok = [x for x in rows if x.get('status') == 'ok']
    ms = sorted(x['ms'] for x in rows if 'ms' in x); lines = 0
    for d, _, fs in os.walk(w + '/out/fn'):
        for f in fs: lines += open(os.path.join(d, f), 'rb').read().count(b'\n')
    print(f'{name}: {os.path.getsize(prog)/1e6:.1f} MB, {len(rows)} functions, {len(ok)} decompiled ({100*len(ok)/len(rows):.2f}%), {lines} lines of C')
    print(f'whole run from nothing: {t:.1f} s = {len(rows)/t:.0f} functions a second ({o.jobs or "default"} workers)')
    if ms: print(f'one function on one core: {statistics.mean(ms):.2f} ms on average, {statistics.median(ms):.2f} median, {ms[int(len(ms)*.99)]:.1f} for the slowest 1%, {ms[-1]:.0f} worst')
    bad = [x for x in rows if x.get('status') != 'ok']
    if bad: print('not decompiled:', {s: sum(x.get('status') == s for x in bad) for s in {x.get('status') for x in bad}})
finally: shutil.rmtree(w, ignore_errors=True)
