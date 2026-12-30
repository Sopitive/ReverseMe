# tests/help_examples.py <reverseme> [N=20] [seed=1] -- run the first example of N random read-only verbs (mylib.dll -> the module in
# the store) and flag BROKEN ones (exit 2 with an unknown-option/usage error). Placeholder names exit 1/4; that is fine.
import subprocess, sys, random, re, os, shlex
B = sys.argv[1]; N = int(sys.argv[2]); seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
verbs = [l.split('\t')[0] for l in subprocess.run([B, 'help', '--list'], capture_output=True, text=True).stdout.splitlines()]
verbs = sorted(set(verbs))
skip = {'attach','detach','status','read','write','deref','chain','bp','bpclear','resume','getlogs','watch','hook','unhook','callnow','call','calljson','setmax','join','instrument','trace','mcp','script','repl','crash','analyze','dumpread','help','--help','-h','version','--version','docs','howto','apropos','classify','jev','decompile-all','emit','compare','builddiff','cachegc','index','reindex','symbols','sym'}
verbs = [v for v in verbs if v not in skip and not v.startswith('--') and not v.startswith('-')]
random.seed(seed); pick = random.sample(verbs, min(N, len(verbs)))
env = dict(os.environ)
bad = 0
for v in pick:
    t = subprocess.run([B, 'help', v], capture_output=True, text=True, env=env).stdout
    m = re.search(r'\nEXAMPLES\n(.*?)(\n[A-Z ]+\n|\Z)', t, re.S)
    ex = None
    if m:
        for l in m.group(1).splitlines():
            if l.strip().startswith('reverseme '): ex = l.strip(); break
    if not ex: print('NOEX   %s' % v); continue
    cmd = ex[len('reverseme '):]
    cmd = cmd.replace('mylib.dll', 'reach_tag_test.exe').replace('haloreach.dll', 'reach_tag_test.exe').replace('game.exe', 'reach_tag_test.exe')
    cmd = re.sub(r'\s+#.*$', '', cmd)
    try: args = shlex.split(cmd)
    except Exception as e: print('PARSE  %s :: %s' % (v, ex)); bad += 1; continue
    try: r = subprocess.run([B] + args, capture_output=True, text=True, timeout=120, env=env)
    except subprocess.TimeoutExpired: print('TIMEOUT %s :: %s' % (v, ex)); continue
    err = (r.stderr + r.stdout)[:2000]
    flag = 'ok    '
    if r.returncode == 2 and re.search(r'unknown (option|subcommand|command)|usage:|requires|expected|unexpected|missing', err, re.I): flag = 'BROKEN'; bad += 1
    elif r.returncode not in (0, 1, 3): flag = 'EXIT%d ' % r.returncode
    print('%s %s :: %s' % (flag, v, ex[:100]))
    if flag != 'ok    ': print('       ' + err.strip().splitlines()[0][:160] if err.strip() else '')
print('broken:', bad)
