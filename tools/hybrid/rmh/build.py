"""build: turn planned units (plan.py) into an actual patched PE -- relink every chunk at its final address,
rebuild UNWIND_INFO / the exception directory, patch the original bytes, append the new sections.

One call, `apply_units()`, does the whole thing and returns the patched image bytes plus a per-unit record of
exactly which byte ranges changed (verify.py's byte-diff gate checks that against the same `pe`)."""
import struct
from .areas import Area, Placement
from .coff import Coff
from .link import apply as link_apply
from .pdata import read_table, table_bytes
from .pewrite import add_section, next_rva, after_rva, strip_signature, CODE_RX, DATA_R
from .toolchain import asm_text_to_obj
from .emitasm import render
from .unwind import unwind_info, chain_info, empty_info, parse_directive
from .unit import STRATEGY_HOOK, STATUS_PLANNED, STATUS_BUILT

PAD = b"\xcc"


def primary_ops(co, fi, seh_log):
    """(ops, prolog_size) for unwind_info() from chunk 0's recorded `.seh_*` directives (emitasm labels each
    one as rmseh_<fi>_<i>; its assembled offset is the directive's code offset). `.seh_endprologue` has no
    unwind code of its own -- its offset IS the prologue size -- and is not passed to encode_codes."""
    ops, prolog_size = [], 0
    for i, text in enumerate(seh_log):
        kind, args = parse_directive(text)
        label = "rmseh_%d_%d" % (fi, i)
        sym = co.by_name.get(label)
        offset = sym.value if sym else 0
        if kind == "endprologue":
            prolog_size = offset
        else:
            ops.append((offset, kind, args))
    return ops, prolog_size


def rest_sections(co):
    """Non-.rmc_* sections with real bytes: compiler-placed data a chunk's code refers to (e.g. a switch's
    jump table). Each needs its own placement in the appended data area, same as a code chunk does.

    render() always emits EVERY function in the shared list, one chunk each, so a build pass for one unit
    gets every OTHER function's code too (ignored -- harmless) and the whole shared `rest`, which the
    assembler can merge across functions (two switches' jump tables ending up in ONE `.rdata`, each at its
    own offset). Such a section is still placed whole; link.ForeignChunk makes apply() skip only the
    relocations that belong to a function this build pass isn't placing."""
    return [s for s in co.secs[1:] if not s.name.startswith(".rmc_") and s.size and not s.is_bss]


def apply_units(pe, units, syms, rmx, workdir, tag):
    """units: plan.plan_all() already set each one's .strategy/.chunks (status STATUS_PLANNED) AND its own
    .funcs/.rest (the asmparse lists from THAT unit's own compile -- a project build calls plan_all once per
    class, each its own clang invocation, so two units here can easily belong to different ones; nothing
    below assumes they're the same, or even comparable, across units). Mutates `pe` in place: strips any
    Authenticode signature, patches every unit's original bytes, appends `.rmx` (code), `.rmd` (data: jump
    tables + new UNWIND_INFO) and `.rmp` (the rebuilt RUNTIME_FUNCTION table) and repoints the exception
    directory at it. Returns {unit.rva: (before bytes, after bytes)} for verify.py's byte-diff gate."""
    strip_signature(pe)
    image_base = pe.base
    rmd = Area("rmd")
    planned = [u for u in units if u.status == STATUS_PLANNED]

    # pass 1: re-assemble each unit's FINAL chunks with seh captured (plan_all's own trial objects threw it
    # away), and claim space for every rest-data section a chunk needs (jump tables, float/double constants).
    # Keyed by the unit object itself, never by u.fi: two units from different classes' own compiles can
    # share the same fi (each compile's own COFF numbering starts over at 0).
    recos, rest_secs = {}, {}
    for u in planned:
        parts = [c.blocks for c in u.chunks]
        text, seh = render(u.funcs, u.rest, {u.fi: parts})
        co = Coff(asm_text_to_obj(text, workdir, tag + "_b%d_%d" % (id(u) & 0xffff, u.fi)))
        recos[u] = co
        u.seh_log = seh[u.fi]
        rsecs = rest_sections(co)
        if rsecs:
            rest_secs[u] = [(s, rmd.alloc(len(s.data), align=max(s.align, 1), tag=u.name + " " + s.name)) for s in rsecs]

    # pass 2: `.rmx` is already its final size (every overflow chunk was allocated by plan.py); give both
    # appended areas their base RVA, claim room for each unit's new primary UNWIND_INFO, then resolve every
    # chunk's and rest-section's placement now that both areas have one
    rmx.base = next_rva(pe)
    unwind_off = {}
    for u in planned:
        unwind_off[u] = rmd.alloc(32, align=4, tag=u.name + " unwind")   # 32 B covers any prologue this builds
    rmd.base = after_rva(pe, rmx.base, rmx.size) if rmx.size else next_rva(pe)
    areas = {"rmx": rmx, "rmd": rmd}
    for u in planned:
        for c in u.chunks:
            c.rva = c.placement.resolve(areas)

    # pass 3: relink every chunk and rest-section against those final addresses, and build the new unwind data
    patches = {}                                       # rva -> bytes, written to `pe` (or a new section) in pass 4
    runtime_functions = []                              # (begin, end, unwind_rva) rows to add to the exception table
    for u in planned:
        co = recos[u]
        placed = {}
        for c in u.chunks:
            placed[co.section(c.sec_name)[0].idx] = c.rva
        for s, off in rest_secs.get(u, []):
            placed[s.idx] = rmd.rva(off)
        for c in u.chunks:
            sec = co.section(c.sec_name)[0]
            data, absolute = link_apply(co, sec, sec.data, c.rva, placed, syms, image_base)
            if absolute:
                raise RuntimeError("%s: an absolute 64-bit reference needs a base relocation (not yet supported)" % u.name)
            patches[c.rva] = data
        for s, off in rest_secs.get(u, []):
            data, absolute = link_apply(co, s, s.data, rmd.rva(off), placed, syms, image_base)
            if absolute:
                raise RuntimeError("%s: %s needs a base relocation (not yet supported)" % (u.name, s.name))
            patches[rmd.rva(off)] = data

        primary = u.chunks[0]
        ops, prolog = primary_ops(co, u.fi, u.seh_log)
        info = unwind_info(ops, prolog) if ops or prolog else empty_info()
        uw_rva = rmd.rva(unwind_off[u])
        patches[uw_rva] = info
        u.unwind_bytes, u.unwind_placement = info, Placement("rmd", unwind_off[u])
        runtime_functions.append((primary.rva, primary.rva + primary.size, uw_rva))
        for extra in u.chunks[1:]:
            chain = chain_info(primary.rva, primary.rva + primary.size, uw_rva)
            off = rmd.alloc(len(chain), align=4, tag=u.name + " chain")
            patches[rmd.rva(off)] = chain
            runtime_functions.append((extra.rva, extra.rva + extra.size, rmd.rva(off)))

    # pass 4: patch the original image -- chunk 0 at `rva` (or a bare jmp, for a hook), int3 over the rest of
    # the span this unit owned -- then everything that landed in the two new areas, then the exception table
    changes = {}
    for u in planned:
        before = bytes(pe.read(u.rva, u.original_span))
        if u.strategy == STRATEGY_HOOK:
            target = u.chunks[0].rva
            rel = target - (u.rva + 5)
            new = struct.pack("<Bi", 0xE9, rel) + PAD * (u.original_span - 5)
        else:
            body = patches.pop(u.rva)
            new = body + PAD * (u.original_span - len(body))
        pe.write(u.rva, new)
        changes[u.rva] = (before, new)
        u.status = STATUS_BUILT

    rmx_buf, rmd_buf = bytearray(rmx.size), bytearray(rmd.size)
    for off, n, _ in rmx.items:
        rmx_buf[off:off + n] = patches[rmx.rva(off)].ljust(n, b"\0")[:n]
    for off, n, _ in rmd.items:
        rmd_buf[off:off + n] = patches[rmd.rva(off)].ljust(n, b"\0")[:n]
    if rmx.size:
        add_section(pe, ".rmx", bytes(rmx_buf), CODE_RX)
    if rmd.size:
        add_section(pe, ".rmd", bytes(rmd_buf), DATA_R)

    taken = {u.rva for u in planned}
    original = [(b, e, uw) for b, e, uw in read_table(pe) if b not in taken]
    full = sorted(original + runtime_functions)
    add_section(pe, ".rmp", table_bytes(full), DATA_R)
    rmp = pe.sec(".rmp")
    pe.set_dd(3, rmp.rva, len(full) * 12)
    return changes
