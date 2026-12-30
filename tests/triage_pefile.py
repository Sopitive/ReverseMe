#!/usr/bin/env python3
"""tests/triage_pefile.py [reverseme] [PE files...] -- `triage --json` against pefile (the reference other tools use):
file MD5/SHA-1, imphash (VirusTotal's), Rich hash, checksum verdict and section entropy must agree; the overlay must
agree except that triage does not count an Authenticode table at the end of the file as overlay.
Needs pefile (tools/.uvenv: uv pip install pefile). Default files: 20 Wine DLLs/EXEs if present."""
import glob, hashlib, json, subprocess, sys
try:
    import pefile
except ImportError:
    print('SKIP: pefile is not installed'); sys.exit(0)
exe = sys.argv[1] if len(sys.argv) > 1 else 'build/reverseme'
files = sys.argv[2:] or (sorted(glob.glob('/usr/lib/wine/x86_64-windows/*.dll'))[:14] + sorted(glob.glob('/usr/lib/wine/i386-windows/*.exe'))[:6])
if not files: print('SKIP: no PE files'); sys.exit(0)
bad = 0
for f in files:
    pe = pefile.PE(f)
    j = json.loads(subprocess.run([exe, 'triage', f, '--json'], capture_output=True, text=True, check=True).stdout)
    d = bytes(pe.__data__)
    want = {'md5': hashlib.md5(d).hexdigest(), 'sha1': hashlib.sha1(d).hexdigest(), 'imphash': pe.get_imphash(), 'rich_hash': pe.get_rich_header_hash() or ''}
    diffs = [k for k in want if want[k] != j[k]]
    st = pe.OPTIONAL_HEADER.CheckSum
    if st and (pe.generate_checksum() == st) != j['checksum_ok']: diffs.append('checksum_ok')
    if any(abs(s.get_entropy() - m['entropy']) > 0.002 for s, m in zip(pe.sections, j['sections'])): diffs.append('section entropy')
    ov = pe.get_overlay_data_start_offset()
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if sec.Size and ov == sec.VirtualAddress and sec.VirtualAddress + sec.Size >= len(d): ov = None   # only the signature follows the sections
    ours = j['overlay']['offset'] if j['overlay']['size'] else None
    if ov != ours: diffs.append(f'overlay pefile={ov} ours={ours}')
    print(('ok   ' if not diffs else 'FAIL ') + f, ', '.join(diffs))
    bad += bool(diffs)
print(f'{len(files) - bad}/{len(files)} agree'); sys.exit(1 if bad else 0)
