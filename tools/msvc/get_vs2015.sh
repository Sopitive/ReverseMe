#!/bin/bash
# Install the Visual Studio 2015 compiler (cl 19.00, toolset "14.0") next to the other toolsets.
#   tools/msvc/get_vs2015.sh [toolset root]        (default $RM_MSVC_DIR, else ~/tools/msvc)
# Programs built in 2015-2017 often have code from it. It comes from Microsoft's own Visual Studio 2017 catalogue; every
# file's sha256 is checked against that catalogue. Using it is subject to the Visual Studio licence: read it first.
# Needs python3, cabextract and an installed 14.16 (tools/msvc/get_toolset.sh), whose libraries it uses.
# Result: <root>/14.0/{bin/x64,include,lib/x64}, picked with RM_MSVC_VER=14.0.
set -euo pipefail
root="${1:-${RM_MSVC_DIR:-$HOME/tools/msvc}}"
command -v cabextract >/dev/null || { echo "get_vs2015: cabextract is not installed" >&2; exit 2; }
[ -d "$root/14.16/lib/x64" ] || { echo "get_vs2015: no $root/14.16: install it first (tools/msvc/get_toolset.sh)" >&2; exit 2; }
[ ! -e "$root/14.0" ] || { echo "get_vs2015: $root/14.0 is already there"; exit 0; }
tmp="$(mktemp -d "$root/.vs2015.XXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
python3 -I - "$root" "$tmp" <<'PY'
import glob, hashlib, json, os, re, shutil, subprocess, sys, urllib.request
root, tmp = sys.argv[1:]
def get(url): return urllib.request.urlopen(url, timeout=120).read()
channel = json.loads(get('https://aka.ms/vs/15/release/channel'))
catalogue = json.loads(get(next(i for i in channel['channelItems'] if i['type'] == 'Manifest')['payloads'][0]['url']))
want = {'Tools.Base.X64.Msi': 'bin/x64', 'Tools.HostX64.TargetX64.Msi': 'bin/x64', 'Premium.Tools.HostX64.TargetX64.Msi': 'bin/x64',
        'Tools.Base.X64.Msi.Resources': 'bin/x64/1033', 'Tools.HostX64.TargetX64.Msi.Resources': 'bin/x64/1033', 'CRT.Headers.Msi': 'include'}
out = os.path.join(tmp, '14.0')
for sub in sorted(set(want.values())): os.makedirs(os.path.join(out, sub), exist_ok=True)
for p in catalogue['packages']:
    sub = want.get(p['id'].replace('Microsoft.VisualC.140.', '', 1)) if p['id'].startswith('Microsoft.VisualC.140.') else None
    if not sub or p.get('language') not in (None, 'en-US'): continue
    for x in p['payloads']:
        if not x['fileName'].lower().endswith('.cab'): continue
        print('fetching', p['id'], flush=True)
        data = get(x['url'])
        if hashlib.sha256(data).hexdigest() != x['sha256'].lower(): sys.exit('get_vs2015: %s does not match its checksum' % x['url'])
        d = os.path.join(tmp, 'x', p['id']); os.makedirs(d); cab = os.path.join(d, 'a.cab'); open(cab, 'wb').write(data)
        subprocess.run(['cabextract', '-q', '-d', os.path.join(d, 'x'), cab], check=True)
        for f in os.listdir(os.path.join(d, 'x')):        # cl.exe_<27 characters>_x86[enu]
            m = re.match(r'^(.*)_.{27}_x86(enu)?$', f)
            if m: shutil.copyfile(os.path.join(d, 'x', f), os.path.join(out, sub, m.group(1))); os.chmod(os.path.join(out, sub, m.group(1)), 0o755)
if not os.path.isfile(os.path.join(out, 'bin', 'x64', 'cl.exe')): sys.exit('get_vs2015: the catalogue no longer has the compiler')
for f in glob.glob(os.path.join(root, '14.16', 'bin', 'x64', '*.dll')):   # the runtime the tools themselves need
    if re.match(r'(msvcp|vcruntime|concrt)', os.path.basename(f)) and not os.path.exists(os.path.join(out, 'bin', 'x64', os.path.basename(f))): shutil.copy(f, os.path.join(out, 'bin', 'x64'))
os.makedirs(os.path.join(out, 'lib')); os.symlink('../../14.16/lib/x64', os.path.join(out, 'lib', 'x64'))
os.rename(out, os.path.join(root, '14.0'))
PY
echo "installed Visual Studio 2015's compiler -> $root/14.0"
