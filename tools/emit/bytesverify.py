"""Byte-identity check of a hybrid image's original-bytes blobs (docs/EMIT.md, "Original bytes").

    tools/.uvenv/bin/python -I tools/emit/bytesverify.py <emit dir> <original pe> <linked pe> <lld map> [--json out.json] [--map pieces.tsv] [--skip-imports] [-v]

<emit dir> holds bytes.json, bytes_fixups.jsonl and bytes_syms.tsv from `emit --bytes*`; <linked pe> is the
DLL/EXE linked from bytes.obj (+ the C objects), <lld map> its `lld-link /MAP` file. For every code piece
of every blob:

  1. identical      the piece's bytes in the linked image equal the original's once the fields the fixups
                    cover are zeroed on both sides (the BYTECMP "identical outside relocation fields" notion)
  2. targets        each fixed field, read from the linked image, points at the address the symbol
                    expression of bytes_fixups.jsonl has there (and that symbol is the original
                    target's: the original address of sym + addend equals the original target);
                    a field into another piece (a jump table, an EH table, a sibling chunk) is checked
                    by walking into that piece; an import slot must hold the same import as in the original
  3. pdata          the piece has a RUNTIME_FUNCTION in the linked image with the same extent, whose
                    UNWIND_INFO (checked as a data piece: handler, scope tables, FuncInfo) is identical
                    outside its fixups; the table is sorted
  4. relocs         every 64-bit absolute fixup has a base relocation in the linked image
--skip-imports: the image was linked with /force:unresolved, so only check that each __imp_ field names an import slot of the original.
--map writes orig_rva, linked_rva, size, has_pdata, symbol for every code piece (tests/emit_bytes_host.c reads it).
Prints a summary; exit 1 when anything fails. Needs pefile (pip install pefile).
"""
import bisect, json, os, re, struct, sys
import pefile


def load_imports(pe):
    out = {}
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"], pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
    for d in list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])) + list(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", [])):
        for i in d.imports:
            if i.address:
                out[i.address - pe.OPTIONAL_HEADER.ImageBase] = (d.dll.decode().lower(), i.name.decode() if i.name else "#%d" % i.ordinal)
    return out


def load_relocs(pe):
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    s = set()
    for blk in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []):
        for e in blk.entries:
            if e.type == 10:
                s.add(e.rva)
    return s


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    verbose = "-v" in sys.argv
    emit, orig_p, new_p, map_p = args[:4]
    out_json = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    out_map = sys.argv[sys.argv.index("--map") + 1] if "--map" in sys.argv else None
    skip_imports = "--skip-imports" in sys.argv
    rec = json.load(open(os.path.join(emit, "bytes.json")))
    pieces = {}
    for l in open(os.path.join(emit, "bytes_fixups.jsonl")):
        p = json.loads(l)
        p["rva"] = int(p["rva"], 16)
        pieces[p["rva"]] = p
    starts = sorted(pieces)
    osym = {}
    for l in open(os.path.join(emit, "bytes_syms.tsv")):
        a = l.rstrip("\n").split("\t")
        if len(a) >= 2:
            osym[a[0]] = int(a[1], 16)
    po, pn = pefile.PE(orig_p), pefile.PE(new_p)
    ob, nb = po.OPTIONAL_HEADER.ImageBase, pn.OPTIONAL_HEADER.ImageBase
    io, inn = po.get_memory_mapped_image(), pn.get_memory_mapped_image()
    imp_o, imp_n = load_imports(po), load_imports(pn)
    rel_n = load_relocs(pn)
    msym = {}
    for l in open(map_p, errors="replace"):
        m = re.match(r"\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}\s+(\S+)\s+([0-9A-Fa-f]{16})", l)
        if m:
            msym[m.group(1)] = int(m.group(2), 16) - nb
    dpd = pn.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    pd = {}
    last = -1
    sorted_ok = True
    for i in range(dpd.Size // 12):
        b, e, u = struct.unpack_from("<III", inn, dpd.VirtualAddress + i * 12)
        if b < last:
            sorted_ok = False
        last = b
        pd[b] = (e, u)
    errs = []
    visited = {}
    stats = dict(pieces=0, fields=0, abs64=0, pdata=0, imports=0)

    def err(m):
        if len(errs) < 200:
            errs.append(m)

    def piece_of(t, end_ref=False, allow_end=True):
        if end_ref:   # a range end (scope table End, chain parent end): the piece that ENDS here, not the one that starts here
            i = bisect.bisect_left(starts, t) - 1
            if i >= 0:
                p = pieces[starts[i]]
                if t == p["rva"] + p["size"] and p["size"]:
                    return p, p["size"], True
        i = bisect.bisect_right(starts, t) - 1
        if i >= 0:
            p = pieces[starts[i]]
            if t < p["rva"] + p["size"]:
                return p, t - p["rva"], False
        if not allow_end:   # a branch or RIP-relative operand to the byte after a piece is the next thing, not the piece
            return None
        i = bisect.bisect_left(starts, t) - 1
        if i >= 0:
            p = pieces[starts[i]]
            if t == p["rva"] + p["size"] and p["size"]:
                return p, p["size"], True
        return None

    def split(e):
        m = re.match(r"^(.*?)([+-]0x[0-9A-Fa-f]+)?$", e)
        return m.group(1), int(m.group(2), 16) if m.group(2) else 0

    def check(rva, new, why):
        p = pieces[rva]
        if rva in visited:
            if visited[rva] != new:
                err("%s: piece 0x%X placed at 0x%X and 0x%X" % (why, rva, visited[rva], new))
            return
        visited[rva] = new
        stats["pieces"] += 1
        sz = p["size"]
        if new < 0 or new + sz > len(inn):
            err("%s: piece 0x%X would sit at 0x%X, outside the linked image" % (why, rva, new))
            return
        a, b = bytearray(io[rva:rva + sz]), bytearray(inn[new:new + sz])
        todo = []
        for fx in p["fix"]:
            off, kind, trail, expr, tgt = fx[:5]
            endref = len(fx) > 5 and fx[5] == 1
            w = 8 if kind == "abs64" else 4
            if kind == "rel32":
                nt = new + off + 4 + trail + struct.unpack_from("<i", b, off)[0]
            elif kind == "imgrel32":
                nt = struct.unpack_from("<I", b, off)[0]
            else:
                nt = struct.unpack_from("<Q", b, off)[0] - nb
                stats["abs64"] += 1
                if new + off not in rel_n:
                    err("%s: abs64 at 0x%X has no base relocation" % (p["sym"], new + off))
            a[off:off + w] = bytes(w); b[off:off + w] = bytes(w)
            todo.append((off, kind, expr, tgt, nt, endref))
        stats["fields"] += len(todo)
        if a != b:
            d = next(i for i in range(sz) if a[i] != b[i])
            err("%s (0x%X): bytes differ at +0x%X outside the fixed fields" % (p["sym"], rva, d))
        for off, kind, expr, tgt, nt, endref in todo:
            q = piece_of(tgt, endref, endref or kind != "rel32")
            if q:
                qp, qoff, endhit = q
                check(qp["rva"], nt - qoff, "%s+0x%X" % (p["sym"], off))
                continue
            s, add = split(expr)
            if s == "__ImageBase":
                if nt != add or tgt != add:
                    err("%s+0x%X: __ImageBase%+d resolved to 0x%X (original target 0x%X)" % (p["sym"], off, add, nt, tgt))
            elif s.startswith("__imp_"):
                stats["imports"] += 1
                if skip_imports:   # linked with /force:unresolved: the slots are not there
                    if tgt not in imp_o: err("%s+0x%X: 0x%X is no import slot of the original" % (p["sym"], off, tgt))
                elif tgt not in imp_o or nt not in imp_n or imp_o[tgt][1] != imp_n[nt][1]:
                    err("%s+0x%X: import slot 0x%X -> %s, linked slot 0x%X -> %s" % (p["sym"], off, tgt, imp_o.get(tgt), nt, imp_n.get(nt)))
            else:
                if s not in msym:
                    err("%s+0x%X: symbol %s is not in the link map" % (p["sym"], off, s))
                elif msym[s] + add != nt:
                    err("%s+0x%X: %s%+d is 0x%X in the link map but the field says 0x%X" % (p["sym"], off, s, add, msym[s] + add, nt))
                if s in osym and osym[s] + add != tgt:
                    err("%s+0x%X: %s%+d is 0x%X in the original, the field named 0x%X" % (p["sym"], off, s, add, osym[s] + add, tgt))
                elif s not in osym:
                    err("%s+0x%X: no original address for symbol %s" % (p["sym"], off, s))

    # completeness: an independent linear decode of every code piece of the original must find no RIP-relative field or
    # rel32 branch leaving the piece without a fixup (modrm test, not capstone's disp_size, which is wrong for 66-prefixed ops)
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    missed = 0
    for pc_ in pieces.values():
        if not pc_["code"]:
            continue
        if any(f[3] and False for f in pc_["fix"]): continue
        have = {f[0] for f in pc_["fix"]}
        tabs = [(f[0], f[0] + 4) for f in pc_["fix"] if f[1] == "imgrel32"]
        lo, hi = pc_["rva"], pc_["rva"] + pc_["size"]
        for i in md.disasm(io[lo:hi], ob + lo):
            off = i.address - ob - lo
            if i.modrm_offset and i.modrm_offset < i.size and (i.bytes[i.modrm_offset] & 0xC7) == 5 and i.disp_offset:
                tgt = i.address + i.size + int.from_bytes(i.bytes[i.modrm_offset + 1:i.modrm_offset + 5], "little", signed=True) - ob
                if not (lo <= tgt < hi) and 0 <= tgt < len(io) and off + i.modrm_offset + 1 not in have:
                    missed += 1
                    if missed <= 10:
                        err("%s+0x%X: RIP-relative field (-> 0x%X) has no fixup: %s %s" % (pc_["sym"], off, tgt, i.mnemonic, i.op_str))
            elif i.mnemonic in ("call", "jmp") and i.size in (5,) and i.bytes[0] in (0xE8, 0xE9):
                tgt = i.address + 5 + int.from_bytes(i.bytes[1:5], "little", signed=True) - ob
                if not (lo <= tgt < hi) and off + 1 not in have:
                    missed += 1
                    if missed <= 10:
                        err("%s+0x%X: branch (-> 0x%X) has no fixup" % (pc_["sym"], off, tgt))
    stats["missed"] = missed
    nblob = 0
    mapfile = []
    for b in rec["blobs"]:
        nblob += 1
        for pc in b["pieces"]:
            rva = int(pc["rva"], 16)
            if pc["symbol"] not in msym:
                err("%s: not in the link map" % pc["symbol"])
                continue
            new = msym[pc["symbol"]]
            mapfile.append("%X\t%X\t%d\t%d\t%s" % (rva, new, pc["size"], 1 if pc["pdata"] else 0, pc["symbol"]))
            check(rva, new, b["symbol"])
            if pc["pdata"]:
                stats["pdata"] += 1
                if new not in pd:
                    err("%s: no RUNTIME_FUNCTION at 0x%X" % (pc["symbol"], new))
                    continue
                e, u = pd[new]
                if e - new != pc["size"]:
                    err("%s: pdata extent 0x%X, expected 0x%X" % (pc["symbol"], e - new, pc["size"]))
                check(int(pc["unwind"], 16), u, pc["symbol"] + " unwind")
    for p in rec.get("data_pieces", []):
        pass
    if not sorted_ok:
        err("the linked .pdata is not sorted by begin address")
    res = dict(blobs=nblob, errors=len(errs), **stats, pdata_sorted=sorted_ok)
    print("blobs %d  code+data pieces %d  fixed fields %d  (abs64 %d, imports %d)  pdata entries %d  sorted %s"
          % (nblob, stats["pieces"], stats["fields"], stats["abs64"], stats["imports"], stats["pdata"], sorted_ok))
    print("PASS: every blob is identical outside its fixed fields and every field points where the original's did" if not errs else "FAIL: %d problems" % len(errs))
    for e in errs[:40 if not verbose else 200]:
        print("  " + e)
    if out_json:
        json.dump(res, open(out_json, "w"))
    if out_map:
        open(out_map, "w").write("\n".join(mapfile) + "\n")
    sys.exit(1 if errs else 0)


main()
