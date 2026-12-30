#!/usr/bin/env python3
"""truth.py - ground-truth regression harness for ReverseMe.

The existing guards_*.bat harnesses check the tool against ITSELF (self-consistency).
That cannot catch the failure mode that has actually hurt us: the tool being confidently,
uniformly WRONG. Every case here derives its expected answer from the raw PE bytes using
this file's own minimal PE reader, so a bug in ReverseMe cannot move the goalposts.

Two families:
  TRUTH  - expected value decoded from the instruction bytes by this harness.
  DIFF   - two independent ReverseMe code paths that must agree; disagreement is a bug
           in one of them even when we do not know which.

Usage:  python truth.py [-v] [-k substring]
Exit code 0 = all pass, 1 = at least one FAIL.
"""
import os, re, struct, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# MSBuild writes ReverseMe/x64/Release/ReverseMe.exe; the canonical tool is the ROOT
# x64/Release copy, and the post-build copy does NOT reliably run on incremental builds - a
# 2-minute-stale root binary has already made this suite grade the wrong build. Allow an explicit
# override so a fresh build can be validated even while the canonical copy is locked by a running
# scan (which must be waited out, never killed).
RM = os.environ.get("REVERSEME_EXE") or os.path.join(ROOT, "x64", "Release", "ReverseMe.exe")

BIN = {
    "CE":  r"E:\SteamLibrary\steamapps\common\Halo Campaign Evolved\Meteorite\Binaries\Win64\HaloSimulation_tag_release.dll",
    "MCC": r"C:\Program Files (x86)\Steam\steamapps\common\Halo The Master Chief Collection\MCC\Binaries\Win64\MCC-Win64-Shipping.exe",
    "RCH": r"C:\Program Files (x86)\Steam\steamapps\common\Halo The Master Chief Collection\haloreach\haloreach.dll",
}
MODNAME = {k: os.path.basename(v) for k, v in BIN.items()}


# ---------------------------------------------------------------- independent PE reader
class PE:
    """Deliberately minimal and independent of ReverseMe - this is the oracle."""
    _cache = {}

    def __init__(self, path):
        self.d = open(path, "rb").read()
        e = struct.unpack_from("<I", self.d, 0x3C)[0]
        nsec = struct.unpack_from("<H", self.d, e + 6)[0]
        opt = struct.unpack_from("<H", self.d, e + 20)[0]
        self.base = struct.unpack_from("<Q", self.d, e + 24 + 24)[0]
        self.secs = []
        for i in range(nsec):
            o = e + 24 + opt + i * 40
            nm = self.d[o:o + 8].rstrip(b"\0").decode("latin1")
            vs, va, rs, ro = struct.unpack_from("<IIII", self.d, o + 8)
            ch = struct.unpack_from("<I", self.d, o + 36)[0]
            self.secs.append((nm, va, vs, ro, rs, ch))

    @classmethod
    def get(cls, key):
        if key not in cls._cache:
            cls._cache[key] = cls(BIN[key])
        return cls._cache[key]

    def read_va(self, va, n):
        rva = va - self.base
        for nm, sva, vs, ro, rs, ch in self.secs:
            if sva <= rva < sva + max(vs, rs):
                off = ro + (rva - sva)
                return self.d[off:off + n]
        raise ValueError("VA 0x%X not mapped" % va)


def run(*args, timeout=300):
    # Suppress the speculative prefetch worker. `func` spawns a DETACHED __prefetch process that
    # outlives the command, burns minutes of CPU, and holds ReverseMe.exe open - which fails the
    # next link with LNK1104 and makes the suite look slow for reasons unrelated to the suite.
    # Two orphans at 315 s and 149 s CPU were observed from a single run. Set here rather than
    # left to the caller, because forgetting it costs a build, not just a test.
    env = dict(os.environ, REVERSEME_NO_PREFETCH="1")
    p = subprocess.run([RM] + list(args), capture_output=True, text=True,
                       errors="replace", timeout=timeout, cwd=ROOT, env=env)
    return (p.stdout or "") + (p.stderr or "")


# ------------------------------------------------------------------ ground-truth decoders
def truth_store_width(pe, va):
    """Decode a `mov [reg+disp32], reg` at VA and return (width_bytes, disp).

    The point of this decoder is the REX prefix, which is exactly what fieldio was
    dropping: 48 89 81 <disp32> is a QWORD store, 89 81 <disp32> is a DWORD store.
    Reporting a 64-bit pointer field as 32-bit is a wrong answer, not a cosmetic one.
    """
    b = pe.read_va(va, 16)
    i, rexw = 0, False
    while b[i] in (0x66, 0x67, 0xF2, 0xF3) or 0x40 <= b[i] <= 0x4F:
        if 0x40 <= b[i] <= 0x4F:
            rexw = bool(b[i] & 0x08)
        i += 1
    op = b[i]
    if op not in (0x89, 0x8B):
        raise ValueError("not a mov r/m,r at 0x%X (op=%02X)" % (va, op))
    modrm = b[i + 1]
    mod, rm = modrm >> 6, modrm & 7
    j = i + 2
    if rm == 4:
        j += 1                      # SIB
    disp = 0
    if mod == 1:
        disp = struct.unpack_from("<b", b, j)[0]
    elif mod == 2:
        disp = struct.unpack_from("<i", b, j)[0]
    width = 8 if rexw else (2 if 0x66 in b[:i] else 4)
    return width, disp


def truth_dec_chain_cases(pe, va, limit=64):
    """Walk a compiler decrement-chain switch and return the REAL case constants.

    `test edx,edx; je A; sub edx,1; je B; sub edx,1; je C; ... cmp edx,1; jne default`
    Each je lands on case = (number of decrements so far). The FINAL `cmp edx,imm`
    tests the ALREADY-DECREMENTED register, so its true case value is
    (decrements so far + imm) - NOT the literal imm. Rendering the literal is how the
    decompiler turned case 6 into `p2 == 1`.
    """
    b = pe.read_va(va, limit)
    cases, dec, i = [], 0, 0
    while i < len(b) - 2 and not (b[i] == 0x85 and b[i + 1] == 0xD2):
        i += 1                                            # skip preamble (e.g. xor ecx,ecx)
    while i < len(b) - 2:
        if b[i] == 0x85 and b[i + 1] == 0xD2:            # test edx,edx
            i += 2
            if b[i] == 0x74:                              # je -> case 0
                cases.append(dec)
                i += 2
            continue
        if b[i] == 0x83 and b[i + 1] == 0xEA:              # sub edx, imm8
            dec += b[i + 2]
            i += 3
            if b[i] == 0x74:                               # je -> case <dec>
                cases.append(dec)
                i += 2
            continue
        if b[i] == 0x83 and b[i + 1] == 0xFA:              # cmp edx, imm8  (terminal)
            cases.append(dec + b[i + 2])
            break
        break
    return cases


HOME = {0x08: ("rcx", 1), 0x10: ("rdx", 2), 0x18: ("r8", 3), 0x20: ("r9", 4)}
# REX.R|opcode|modrm for `mov [rsp+disp8], <argreg>` - the arg-register home-slot spill.
SPILL = {(0x48, 0x89, 0x4C): "rcx", (0x48, 0x89, 0x54): "rdx",
         (0x4C, 0x89, 0x44): "r8",  (0x4C, 0x89, 0x4C): "r9"}


def truth_min_arity(pe, va, limit=48):
    """Lower-bound the fastcall arity from prologue home-slot spills.

    Windows x64 gives args 1-4 home slots at [rsp+8/0x10/0x18/0x20] on entry. A callee
    that spills an ARG REGISTER INTO ITS OWN HOME SLOT is provably using that argument.
    `4c 89 44 24 18` = mov [rsp+0x18], r8 -> arg3 is live -> arity >= 3.

    This is mechanical, needs no dataflow, and is precisely the evidence the decompiler
    was throwing away when it printed `[arity UNCERTAIN]` for fn_18056D570 - a function
    whose very first two instructions prove it takes at least 3 arguments. Calling it
    with 1 argument crashed the target process.

    Note the discrimination that matters: storing a NONVOLATILE register (rbx, rsi, rdi)
    into a home slot is a callee-save, NOT an argument - `48 89 5c 24 10` (mov [rsp+0x10],
    rbx) must not be counted as evidence for arg2.
    """
    b = pe.read_va(va, limit)
    n, i = 0, 0
    while i < len(b) - 4:
        key = (b[i], b[i + 1], b[i + 2])
        if key in SPILL and b[i + 3] == 0x24:
            slot = b[i + 4]
            want = SPILL[key]
            if slot in HOME and HOME[slot][0] == want:     # arg reg in ITS OWN slot
                n = max(n, HOME[slot][1])
            i += 5
            continue
        if b[i] in (0x50 + k for k in range(8)) or (b[i] == 0x41 and b[i + 1] in (0x54, 0x55, 0x56, 0x57)):
            break                                          # reached the push block
        i += 1
    return n


# ----------------------------------------------------------------------------- test cases
FAILS, RESULTS = [], []


def case(name, fn):
    RESULTS.append((name, fn))


def t_fieldio_rex_width():
    """fieldio must not drop the REX.W prefix and call a qword store a dword store."""
    pe = PE.get("CE")
    width, disp = truth_store_width(pe, 0x18051BCC1)
    assert (width, disp) == (8, 0x57300), "oracle disagrees: %s" % ((width, disp),)
    out = run("fieldio", MODNAME["CE"], "0x57300", "--dll", BIN["CE"])
    # The width lives on the INDENTED continuation line under the site header, not on the
    # header itself. Reading only the header made this report a fixed tool as still broken.
    lines = out.splitlines()
    site = []
    for i, l in enumerate(lines):
        if "51BCC1" in l.upper():
            site.append(l)
            for cont in lines[i + 1:]:
                if not cont.strip() or not cont[:1].isspace():
                    break
                site.append(cont)
    if not site:
        return False, "fieldio did not report the store at 0x51BCC1 at all"
    txt = " ".join(site).lower()
    if "qword" in txt or "u64" in txt or "8-byte" in txt or "int64" in txt:
        return True, "qword reported (bytes: 48 89 81 00 73 05 00)"
    return False, "bytes are REX.W (qword) but fieldio says: %s" % site[0].strip()


def t_switch_case_constant():
    """The decompiler must not print a decrement-chain's literal imm as the case value."""
    pe = PE.get("MCC")
    cases = truth_dec_chain_cases(pe, 0x1401E4C28)
    assert cases[-1] == 6, "oracle disagrees: %s" % cases
    out = run("func", "MCC-Win64-Shipping.exe+0x1E4C28", "--dll", BIN["MCC"], "--native")
    # The terminal comparison is against original edx == 6. A rendered `== 1` is the bug.
    bad = re.findall(r"[Pp]2\s*==\s*(?:0x)?1\b", out)
    if bad:
        return False, ("renders `p2 == 1` for a chain whose terminal case is %d "
                       "(5 decrements + cmp 1)" % cases[-1])
    return True, "no fabricated `p2 == 1`; true cases %s" % cases


def t_arity_from_home_spill():
    """A callee that spills r8 to [rsp+0x18] takes >= 3 args - never 'UNCERTAIN'."""
    pe = PE.get("CE")
    n = truth_min_arity(pe, 0x18056D570)
    assert n >= 3, "oracle disagrees: min arity %d" % n
    out = run("func", "HaloSimulation_tag_release.dll+0x56D570", "--dll", BIN["CE"], "--native")
    # Match the prototype by SHAPE, not by the synthetic `fn_<VA>` name. Once the tool began
    # resolving names from the annotation store this function started rendering as
    # `Membership_Bootstrap(...)`, and a name-pinned regex reported the improvement as a defect.
    m = re.search(r"^\w[\w \*&:<>]*\s[\w:~]+\s*\(([^)]*)\)", out, re.M)
    if not m:
        return False, "no prototype line rendered for fn_18056D570"
    params = [p for p in m.group(1).split(",") if p.strip()]
    if "..." in m.group(1):
        return False, "prototype rendered as (...) though r8 home-spill proves arity >= %d" % n
    if len(params) < n:
        return False, "prototype shows %d params; home-slot spills prove >= %d" % (len(params), n)
    return True, "arity %d >= oracle %d" % (len(params), n)


def t_ripxref_finds_unwindless_code():
    """Regression: ripxref once scanned only .pdata and returned confident false zeros."""
    pe = PE.get("MCC")
    b = pe.read_va(0x1401E4C4C, 3)
    assert b == b"\x48\x8d\x0d", "oracle disagrees: %s" % b.hex()
    tgt = 0x1401E4C4C + 7 + struct.unpack("<i", pe.read_va(0x1401E4C4C + 3, 4))[0]
    out = run("ripxref", "MCC-Win64-Shipping.exe", hex(tgt), "--dll", BIN["MCC"])
    if "0x1E4C4C" in out.upper() or "1e4c4c" in out.lower():
        return True, "found the lea at +0x1E4C4C (target 0x%X)" % tgt
    if re.search(r"\b0 referencing", out):
        return False, "reports 0 sites but 0x1E4C4C provably references 0x%X" % tgt
    return False, "did not report the site at +0x1E4C4C"


def t_no_silent_zero_without_coverage():
    """Any zero-result scan must state its coverage, so 'none' can't read as 'absent'."""
    out = run("ripxref", "MCC-Win64-Shipping.exe", "0x140000000", "--dll", BIN["MCC"])
    if re.search(r"\b0 referencing", out) and not re.search(r"scanned|NOT SCANNED", out):
        return False, "zero result printed with no coverage statement"
    return True, "coverage reported alongside result"


def t_addr_grammar_uniform():
    """The ADDRESS argument must accept `module+0xRVA` everywhere, as `func` does.

    Not an arity complaint - ripxref/fieldio legitimately take <module> <addr>. The defect
    is that the addr slot itself rejects the one form the tool's own help text teaches:
    `func haloreach.dll+0x3C4004` works, `ripxref <mod> haloreach.dll+0x3C4004` errors.
    Every pivot between verbs therefore needs a manual rewrite of the address.
    """
    mod, dll = MODNAME["CE"], BIN["CE"]
    combined = "%s+0x4C1210" % mod
    bad = []
    for verb, argv in (("func", [combined, "--dll", dll, "--native"]),
                       ("ripxref", [mod, combined, "--dll", dll, "--max", "1"]),
                       ("fieldio", [mod, combined, "--dll", dll])):
        out = run(verb, *argv)
        if re.search(r"bad address|usage:|could not parse|invalid address", out, re.I):
            bad.append(verb)
    if bad:
        return False, "addr slot rejects `module+0xRVA` in: %s (func accepts it)" % ", ".join(bad)
    return True, "module+0xRVA accepted in the addr slot by func/ripxref/fieldio"


def t_fieldio_recovery_anchor_keeps_rex():
    """The byte-recovery path must not anchor past a REX prefix.

    fieldio reports this store at +0x51BCC2 with bytes `89 81 00 73 05 00` (dword). The
    real instruction starts at +0x51BCC1 with `48 89 81 00 73 05 00` (qword). The resync
    /recovery prefilter scans for the `89 81 <disp32>` opcode pattern and anchors ON it,
    never backing up over the REX prefix that owns it - so it reports both the WRONG
    ADDRESS (off by one) and the WRONG WIDTH (a 64-bit pointer store as 32-bit).
    """
    pe = PE.get("CE")
    width, disp = truth_store_width(pe, 0x18051BCC1)
    assert (width, disp) == (8, 0x57300)
    out = run("fieldio", MODNAME["CE"], "0x57300", "--dll", BIN["CE"])
    # NB: match case-insensitively on the DIGITS only. `"0x51BCC1" in out.upper()` can never be
    # true - .upper() also uppercases the `0x` prefix into `0X` - so this case spent its whole life
    # reporting "not reported at all" regardless of what the tool did. A test that cannot pass is
    # indistinguishable from a real defect, which is worse than having no test.
    up = out.upper()
    if "0X51BCC2" in up:
        return False, "anchored at +0x51BCC2 (past the 0x48 REX) - reports qword store as dword"
    if "0X51BCC1" not in up:
        return False, "store at +0x51BCC1 not reported at all"
    return True, "anchored at +0x51BCC1 with the REX prefix intact"


def t_readstatic_byte_exact():
    """Foundation check: if raw byte reads are wrong, every other answer is worthless."""
    pe = PE.get("CE")
    want = pe.read_va(0x18056D570, 32)
    out = run("readstatic", "HaloSimulation_tag_release.dll+0x56D570", "32", "--dll", BIN["CE"])
    got = bytes.fromhex("".join(re.findall(r"^0x[0-9A-Fa-f]+\s+((?:[0-9A-F]{2}[ ]+)+)",
                                           out, re.M)).replace(" ", ""))
    if got[:32] != want:
        return False, "readstatic bytes != file bytes\n      want %s\n      got  %s" % (
            want.hex(" "), got[:32].hex(" "))
    return True, "32/32 bytes match the file exactly"


def t_field_sites_anchor_on_real_instructions():
    """SWEEP that generalises the fieldio REX bug beyond the one site we know about.

    Every field-verb hit prints an ADDRESS and the BYTES it decoded. Two things must hold
    for each, and both are checkable against the file with no decoder at all:
      (a) the printed bytes equal the file's bytes at the printed address; and
      (b) the byte immediately BEFORE the printed address is not a REX prefix (0x40-0x4F)
          that would own the printed opcode - i.e. we did not anchor one byte late.
    (b) is what catches the whole class: an anchor that skips a REX reports both a wrong
    address and a wrong operand width, and (a) alone cannot see it because the truncated
    bytes still 'match' the file at the shifted address.
    """
    pe = PE.get("CE")
    bad, checked = [], 0
    for disp in ("0x57300", "0x572F8", "0x57238", "0x5B460", "0x45F8"):
        out = run("fieldio", MODNAME["CE"], disp, "--dll", BIN["CE"], timeout=900)
        # Line-pair scan instead of a multiline regex: a hit line carries the ADDRESS,
        # the next line carries the disassembly and its `; XX XX` byte comment.
        addr_re = re.compile(r'HaloSimulation_tag_release\.dll\+0x([0-9A-Fa-f]+)')
        # Trailing `\s+` after the last byte would never match - the line ends on a hex pair.
        byte_re = re.compile(r';\s*((?:[0-9A-Fa-f]{2}[ ]?)+)$')
        olines = out.split(chr(10))
        for li in range(len(olines) - 1):
            if olines[li].lstrip().startswith('//'):
                continue
            am = addr_re.search(olines[li])
            bm = byte_re.search(olines[li + 1].rstrip())
            if not (am and bm):
                continue
            m = (am, bm)
            va = 0x180000000 + int(m[0].group(1), 16)
            shown = bytes.fromhex(m[1].group(1).replace(" ", ""))
            checked += 1
            if pe.read_va(va, len(shown)) != shown:
                bad.append("+0x%X: printed bytes != file bytes" % (va - 0x180000000))
                continue
            prev = pe.read_va(va - 1, 1)[0]
            if 0x40 <= prev <= 0x4F and shown[0] in (0x89, 0x8B, 0x01, 0x03, 0x39, 0x3B):
                bad.append("+0x%X: anchored past REX %02X (width and address both wrong)"
                           % (va - 0x180000000, prev))
    if bad:
        joined = (chr(10) + "      ").join(bad[:8])
        return False, "%d/%d site(s) mis-anchored:%s      %s" % (
            len(bad), checked, chr(10), joined)
    if checked == 0:
        # A sweep that verified NOTHING must never report PASS - that is the exact failure
        # mode this harness exists to catch, and it caught itself committing it.
        return False, ("VACUOUS: parsed 0 field sites out of the output, so nothing was "
                       "checked. Fix the parser before trusting this case.")
    return True, "%d field site(s) anchor on real instruction starts" % checked


def t_arity_not_over_reported():
    """The mirror of 'UNCERTAIN': claiming a parameter that provably is not one.

    fn_1804C1210 is rendered `fn_1804C1210(p1 /* rcx */, p2 /* rdx */)`, but its whole body
    is 56 bytes and begins:
        48 8B 41 18            mov    rax, [rcx+0x18]
        48 8D 15 E5 ED B3 FF   lea    rdx, [rip-0x4C121B]      <- rdx DEFINED before any read
    RDX is written by that lea before it is ever read, so it cannot be an incoming argument.
    This is more dangerous than `[arity UNCERTAIN]` because it looks confident: a caller that
    believes the signature will pass a second argument that the callee never reads, and - worse
    in the other direction - a reader will think the function is parameterised on something it
    computes internally.

    Rule the tool should apply: an arg register counts as a parameter only if it is READ BEFORE
    IT IS WRITTEN along some path from entry (live-in), not merely because it is mentioned.
    """
    pe = PE.get("CE")
    b = pe.read_va(0x1804C1210, 12)
    # Oracle: confirm from the bytes that rdx's first appearance is as a lea destination.
    assert b[0:4] == bytes([0x48, 0x8B, 0x41, 0x18]), "oracle: unexpected entry %s" % b.hex()
    assert b[4:7] == bytes([0x48, 0x8D, 0x15]), "oracle: expected `lea rdx,[rip+..]` at +4"
    out = run("func", "HaloSimulation_tag_release.dll+0x4C1210", "--dll", BIN["CE"], "--native")
    # Shape-matched, not name-pinned: this renders as SessionParamCanCommit_lifeCycle69 once
    # annotation names resolve. See the note in t_arity_from_home_spill.
    m = re.search(r"^\w[\w \*&:<>]*\s[\w:~]+\s*\(([^)]*)\)", out, re.M)
    if not m:
        return False, "no prototype rendered"
    if re.search(r"\brdx\b|p2", m.group(1)):
        return False, ("claims a 2nd param (%s) but rdx is write-before-read "
                       "(`lea rdx,[rip-0x4C121B]` at +4) - it is a 1-arg function"
                       % m.group(1).strip())
    return True, "correctly renders a single parameter"


def t_switch_selector_not_stale_register():
    """A switch selector must not be printed as a register that was REBOUND before the jump.

    fn_1804C1210 renders `switch (rcx)`. At entry rcx is the SESSION POINTER, but four
    instructions later `48 63 88 60 B4 05 00` (movsxd rcx, dword [rax+0x5B460]) rebinds rcx to
    the life-cycle state that is actually dispatched on. Printing `rcx` therefore names a
    completely different value than the one being switched on, and a reader concludes the
    function branches on a pointer. The correct rendering is the loaded expression, e.g.
    `switch (*(int32_t*)(*(session+0x18) + 0x5B460))`.
    """
    pe = PE.get("CE")
    b = pe.read_va(0x1804C1210, 18)
    assert b[11:18] == bytes([0x48, 0x63, 0x88, 0x60, 0xB4, 0x05, 0x00]), \
        "oracle: expected movsxd rcx,[rax+0x5B460] at +11, got %s" % b[11:18].hex()
    out = run("func", "HaloSimulation_tag_release.dll+0x4C1210", "--dll", BIN["CE"], "--native")
    # Greedy up to the `)` that precedes the brace: a selector is itself a parenthesised
    # expression, so `[^)]*` truncated `*(u32*)(p1->field_0x18 + 0x5B460)` to `*(u32*` and
    # then failed it for not mentioning 0x5B460 - a correct rendering reported as a defect.
    m = re.search(r"switch\s*\((.*)\)\s*\{", out)
    if not m:
        return False, "no switch rendered at all"
    sel = m.group(1).strip()
    if sel in ("rcx", "p1", "0x1"):
        return False, ("selector printed as `%s`; rcx was rebound by "
                       "`movsxd rcx,[[rcx+0x18]+0x5B460]` - names the session pointer, not the "
                       "life-cycle value actually dispatched on" % sel)
    if "5B460" not in sel.upper():
        return False, "selector `%s` does not reference the loaded field +0x5B460" % sel
    return True, "selector resolves to the loaded life-cycle field"


def truth_direct_call_sites(pe, target_va):
    """Every `call rel32` / `jmp rel32` in executable sections that lands on target_va.

    Byte-level and decoder-free, so it cannot share a disassembler's failure modes. It can
    over-report (coincidental E8/E9 bytes inside data or mid-instruction), which is why it
    is used to VALIDATE a tool's site list rather than to define one.
    """
    hits = set()
    for nm, sva, vs, ro, rs, ch in pe.secs:
        if not (ch & 0x20000000) or not rs:
            continue
        blob = pe.d[ro:ro + rs]
        for i in range(len(blob) - 4):
            if blob[i] not in (0xE8, 0xE9):
                continue
            rel = struct.unpack_from("<i", blob, i + 1)[0]
            if pe.base + sva + i + 5 + rel == target_va:
                hits.add(sva + i)
    return hits


def t_ripxref_agrees_with_reach_on_direct_calls():
    """ripxref must find every direct call site, not a fraction of them.

    The bug this pins: ripxref disassembled each 256 KB window with a single cs_disasm call.
    cs_disasm STOPS at the first byte it cannot decode and returns only what preceded it, so
    one bad byte silently discarded the rest of the window. Measured on the CE sim DLL,
    `ripxref 0xDF10` reported 4 sites where 86 exist - a 95% false-negative rate on a verb
    whose zero is routinely read as proof of absence. The found 4 clustered near window
    starts, so the output looked like a plausible sparse answer rather than a broken scan.

    Structure of the check: the byte oracle validates `reach` first (every site reach claims
    must be a real rel32 encoding); reach then serves as the floor ripxref must clear. That
    keeps this from degenerating into the tool grading itself.
    """
    pe = PE.get("CE")
    mod, dll = MODNAME["CE"], BIN["CE"]
    target = pe.base + 0xDF10
    oracle = truth_direct_call_sites(pe, target)
    if len(oracle) < 20:
        return False, "oracle found only %d rel32 sites; expected a hot callee" % len(oracle)

    reach_out = run("reach", mod, "0xDF10", "--dll", dll)
    reach_sites = {int(x, 16) for x in re.findall(r"call @ \+0x([0-9A-Fa-f]+)", reach_out)}
    if not reach_sites:
        return False, "reach reported no direct call sites to cross-check against"
    bogus = reach_sites - oracle
    if bogus:
        return False, ("reach claims %d site(s) with no rel32 encoding to the target, e.g. +0x%X"
                       % (len(bogus), sorted(bogus)[0]))

    rip_out = run("ripxref", mod, "0xDF10", "--dll", dll)
    rip_sites = {int(x, 16) for x in re.findall(r"\+0x([0-9A-Fa-f]+)\s+(?:call|jmp)\s", rip_out)}
    missing = reach_sites - rip_sites
    if missing:
        return False, ("ripxref found %d of %d byte-verified call sites; missed %d, e.g. +0x%X"
                       % (len(rip_sites), len(reach_sites), len(missing), sorted(missing)[0]))
    return True, "ripxref found all %d byte-verified direct call sites" % len(reach_sites)


def t_fieldio_scans_all_executable_bytes():
    """fieldio must sweep every executable byte, not just .pdata / discovered functions.

    This is the same defect class already fixed in ripxref, which used to scan only
    `.pdata union known-functions` and therefore returned confident zeros for references
    living in unwind-less code. Proven to matter: the `lea rcx,[rip+...]` at MCC+0x1E4C4C
    sits in exactly such a gap. fieldio currently reports ~95% coverage on the CE sim DLL,
    leaving ~392 KB of executable bytes never examined for field access.

    To fieldio's credit it DISCLOSES the gap rather than implying completeness, so this is
    a coverage hole and not a dishonest answer - but a field access in the missing 5% is
    still invisible. Fix: sweep executable sections in windows (as ripxref now does) and
    keep .pdata for ATTRIBUTION only.
    """
    out = run("fieldio", MODNAME["CE"], "0x57300", "--dll", BIN["CE"])
    m = re.search(r"(\d+) of (\d+) executable byte\(s\) lie outside", out)
    if not m:
        if re.search(r"not scanned|were not scanned", out):
            return False, "reports unscanned bytes in an unrecognised format"
        return True, "no unscanned-executable-bytes disclosure (full coverage)"
    missed, total = int(m.group(1)), int(m.group(2))
    return False, ("%d of %d executable bytes (%.1f%%) never scanned for field access - same "
                   ".pdata-gating defect already fixed in ripxref"
                   % (missed, total, 100.0 * missed / total))


def t_computed_jumps_are_accounted_for():
    """Every register-indirect jump must be ACCOUNTED FOR: resolved, or declared unresolved.

    sub_18055C720 contains five register-indirect jumps, byte-verified in the file:
    0x18055C774 / 0x18055C7D0 / 0x18055D2DF / 0x18055D6C8 are `ff e1` (jmp rcx) and
    0x18055D637 is `ff e0` (jmp rax).

    NOTE ON A WRONG READING OF THIS, recorded because it nearly became a filed defect: the
    audit line says `0 indirect jmp(s)` for this function, which looks like a miscount of five.
    It is not. That counter means UNRESOLVED indirect jumps - incremented only when
    `jtTargets.empty()` - and the following line discloses `5 computed jump(s) RESOLVED via
    their MSVC RVA jump table to 32 concrete target(s)`. The tool is right and the naive
    reading was wrong; verify what a counter MEANS before calling it a lie.

    What genuinely matters is the invariant this case pins: a computed jump must never vanish
    silently. Either it is resolved (and the arms analysed) or it is declared unresolved (so
    the reader knows the CFG is incomplete and that whyreached's MUST-hold list is only as
    sound as the edges it could see). Both are honest; disappearing is not.
    """
    pe = PE.get("CE")
    for va in (0x18055C774, 0x18055C7D0, 0x18055D2DF, 0x18055D6C8):
        assert pe.read_va(va, 2) == b"\xff\xe1", "oracle: expected `jmp rcx` at 0x%X" % va
    assert pe.read_va(0x18055D637, 2) == b"\xff\xe0", "oracle: expected `jmp rax` at 0x18055D637"
    real = 5

    audit = run("whyreached", MODNAME["CE"], "0x18055D494", "--dll", BIN["CE"])
    m = re.search(r"(\d+) indirect jmp\(s\)", audit)
    if not m:
        return False, "decode audit does not report an indirect-jmp count at all"
    unresolved = int(m.group(1))
    r = re.search(r"(\d+) computed jump\(s\) RESOLVED", audit)
    resolved = int(r.group(1)) if r else 0

    if resolved + unresolved != real:
        return False, ("%d byte-verified computed jump(s) but the audit accounts for only %d "
                       "(%d resolved + %d declared unresolved) - the remainder vanished from "
                       "the CFG with no disclosure" % (real, resolved + unresolved,
                                                       resolved, unresolved))
    return True, ("all %d computed jump(s) accounted for (%d resolved, %d declared unresolved)"
                  % (real, resolved, unresolved))


def t_avx_store_is_a_write():
    """A VEX-encoded store must be reported as a WRITE by every verb that classifies access.

    Ground truth, byte-verified at 0x18055D4FC:
        c4 c1 7c 11 85 84 45 00 00   vmovups ymmword ptr [r13 + 0x4584], ymm0
    VEX opcode 0x11 is the STORE form (0x10 is the load). capstone reports this memory
    destination as CS_AC_READ with no CS_AC_WRITE, and because access != 0 the "access
    unset" fallback never fired. Every verb built on it then agreed the field is read-only:
    the digest field map printed `+0x4584 y r`, `fieldwrite 0x4584` found 0 sites, and
    `digest --where writes:0x4584` matched 0 of 14674 functions.

    That mutual agreement is what makes it dangerous - it reads as corroboration. An RE pass
    concluded the machine tier "is only ever bulk-copied" and shipped that as a finding.
    Fixed by trusting the ENCODING for the MOV family: memory in operand 0 is the destination.
    """
    pe = PE.get("CE")
    b = pe.read_va(0x18055D4FC, 9)
    assert b == bytes([0xC4, 0xC1, 0x7C, 0x11, 0x85, 0x84, 0x45, 0x00, 0x00]), \
        "oracle: expected the vmovups store at 0x18055D4FC, got %s" % b.hex(" ")

    dig = run("digest", MODNAME["CE"], "0x55C720", "--dll", BIN["CE"])
    m = re.search(r"\+0x4584\s+(\S+)\s+(\S+)", dig)
    if not m:
        return False, "digest did not report field +0x4584 at all"
    width, acc = m.group(1), m.group(2)
    if "w" not in acc:
        return False, ("digest field map says +0x4584 is `%s %s` - a ymm STORE reported as "
                       "read-only" % (width, acc))

    fw = run("fieldwrite", MODNAME["CE"], "0x4584", "--in", "0x55C720", "--dll", BIN["CE"])
    if "0x55D4FC" not in fw.upper().replace("0X", "0x"):
        if re.search(r"\b0 write site", fw):
            return False, "fieldwrite reports 0 write sites for a byte-verified ymm store"
        return False, "fieldwrite did not report the store at +0x55D4FC"
    return True, "ymm store at +0x55D4FC classified as a write by digest and fieldwrite"


def t_verbs_agree_on_writers():
    """digest --where writes:X and fieldwrite X must not disagree about who writes a field.

    MemAccess.h exists so that "does this operand write?" has ONE answer. It did not:
    DigestAnalysis.h read capstone's raw op.access instead of calling the shared classifier,
    so digest could and did disagree with fieldwrite. Two verbs that disagree about who
    produces a field will eventually be used to prove opposite things about the same code.
    """
    dig = run("digest", MODNAME["CE"], "--where", "writes:0x4584", "--list", "--dll", BIN["CE"])
    dig_fns = {int(x, 16) for x in re.findall(r"dll\+0x([0-9A-Fa-f]+)", dig)}
    fw = run("fieldwrite", MODNAME["CE"], "0x4584", "--dll", BIN["CE"])
    # Derive the owning function from SITE_RVA minus the printed offset, rather than parsing a
    # `sub_<VA>` name. Owner names are now real (`in BuildAndCommitInitialParticipants+0x560`),
    # and a name-pinned parser silently produced an empty set - reporting agreement as conflict.
    fw_fns = set()
    for m in re.finditer(r"dll\+0x([0-9A-Fa-f]+)\s+in\s+\S+\+0x([0-9A-Fa-f]+)", fw):
        fw_fns.add(int(m.group(1), 16) - int(m.group(2), 16))
    if not dig_fns and not fw_fns:
        return False, "both verbs report no writers for a byte-verified ymm store"
    if dig_fns != fw_fns:
        return False, ("disagreement: digest says {%s}, fieldwrite says {%s}"
                       % (", ".join("0x%X" % a for a in sorted(dig_fns)),
                          ", ".join("0x%X" % a for a in sorted(fw_fns))))
    return True, ("both verbs name the same %d writer(s): %s"
                  % (len(dig_fns), ", ".join("0x%X" % a for a in sorted(dig_fns))))


def t_literal_pattern_zero_is_flagged():
    """A regex-looking `~pat` that matches nothing must say the match was LITERAL.

    `--where string:~pat` is a literal substring test, but `~` reads as "pattern here" and
    the help documents it with no qualifier. Measured: `string:~[a-z]` -> 0 functions and
    `string:~.*` -> 1. An agent that writes `string:~forge|sandbox`, gets 0, and concludes
    the subsystem is absent has been misled by syntax, not informed by evidence.
    """
    out = run("digest", MODNAME["CE"], "--where", "string:~[a-z]", "--list", "--dll", BIN["CE"])
    if not re.search(r"\b0 of \d+ function", out):
        return True, "pattern matched something; nothing to warn about"
    if "LITERALLY" not in out and "literal" not in out.lower():
        return False, ("`string:~[a-z]` returned 0 with no warning that matching is literal - "
                       "a syntax mistake presented as evidence of absence")
    return True, "literal-match warning shown on a metacharacter pattern with 0 hits"


def t_scan_coverage_is_measured_not_assumed():
    """A coverage banner must report bytes DECODED, never bytes intended.

    ripxref used to do `scannedBytes += clen` for a whole 256 KB window even when the
    disassembler bailed on byte 3 of it, so the reassuring line 'scanned 7921388 bytes'
    was itself fabricated - the accounting added to make the verb honest was lying. A
    coverage number that cannot go down is not a measurement.
    """
    out = run("ripxref", MODNAME["CE"], "0xDF10", "--dll", BIN["CE"])
    if not re.search(r"\d+ referencing site", out):
        return False, "no result line to attach coverage to"
    m = re.search(r"could NOT be decoded", out)
    if not m:
        # Acceptable only if the scan genuinely decoded everything.
        if re.search(r"coverage:", out):
            return False, "coverage line present but does not state undecoded bytes"
        return True, "no undecoded bytes reported (full coverage claimed)"
    if re.search(r"100(\.0)?%", out):
        return False, "reports a rounded 100% while also reporting undecoded bytes"
    return True, "coverage stated as an absolute undecoded-byte count"


case("fieldio: REX.W qword store not reported as dword", t_fieldio_rex_width)
case("decompile: decrement-chain switch case constant", t_switch_case_constant)
case("decompile: arity from home-slot spill (no UNCERTAIN)", t_arity_from_home_spill)
case("ripxref: finds refs in code lacking .pdata", t_ripxref_finds_unwindless_code)
case("honesty: zero result always states coverage", t_no_silent_zero_without_coverage)
case("grammar: module+0xRVA accepted in addr slot", t_addr_grammar_uniform)
case("fieldio: recovery anchor preserves REX prefix", t_fieldio_recovery_anchor_keeps_rex)
case("foundation: readstatic bytes match the file", t_readstatic_byte_exact)
case("sweep: field sites anchor on real instructions", t_field_sites_anchor_on_real_instructions)
case("decompile: arity not over-reported (write-before-read)", t_arity_not_over_reported)
case("decompile: switch selector is not a rebound register", t_switch_selector_not_stale_register)
case("ripxref: finds ALL direct call sites (window resync)", t_ripxref_agrees_with_reach_on_direct_calls)
case("honesty: scan coverage is measured, not assumed", t_scan_coverage_is_measured_not_assumed)
case("fieldio: scans all executable bytes", t_fieldio_scans_all_executable_bytes)
case("honesty: computed jumps are accounted for", t_computed_jumps_are_accounted_for)
case("digest: AVX store classified as a write", t_avx_store_is_a_write)
case("digest/fieldwrite agree on who writes a field", t_verbs_agree_on_writers)
case("honesty: literal ~pattern with 0 hits is flagged", t_literal_pattern_zero_is_flagged)


def main():
    verbose = "-v" in sys.argv
    filt = None
    if "-k" in sys.argv:
        filt = sys.argv[sys.argv.index("-k") + 1]
    if not os.path.exists(RM):
        print("ReverseMe.exe not found at %s" % RM)
        return 2
    npass = nfail = 0
    for name, fn in RESULTS:
        if filt and filt.lower() not in name.lower():
            continue
        try:
            ok, detail = fn()
        except Exception as ex:
            ok, detail = False, "harness error: %s: %s" % (type(ex).__name__, ex)
        print("%s  %s" % ("PASS" if ok else "FAIL", name))
        if not ok or verbose:
            print("      %s" % detail)
        npass, nfail = npass + bool(ok), nfail + (not ok)
    print("\n%d passed, %d failed" % (npass, nfail))
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
