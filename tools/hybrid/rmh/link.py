"""link: apply an object's relocations to bytes that will live at known RVAs (a one-purpose linker)."""
import struct
from .coff import BIAS


class LinkError(Exception):
    pass


class ForeignChunk(LinkError):
    """A relocation into a `.rmc_*` chunk that belongs to a DIFFERENT function in the same batch (render()
    always emits every function; a shared `rest` data blob -- e.g. two switch jump tables the assembler
    merged into one `.rdata` -- can end up with entries for both). apply() skips that one relocation: the
    bytes stay as the compiler's own in-batch addend, dead data this build's own code never reaches."""
    pass


def sym_rva(co, sym, placed, syms, helper_rva=None):
    """RVA of a COFF symbol. A name the ORIGINAL module actually has (another function, a global, an
    import) always resolves to ITS real address, even when this throwaway compile also happens to define it
    locally -- render() emits every function in the shared list on every build pass, so a call from one
    candidate to another is, as far as THIS object file is concerned, just another local label. It must not
    resolve that way: external callers reach a taken-over function at its ORIGINAL rva regardless of
    strategy (continuation falls through there; a hook's jmp stub still starts there), so that is the one
    address every reference to it should use. Only a symbol with no such real-module meaning (a chunk's own
    section symbol, a synthetic block/seh label, a jump-table's local target) falls back to this build
    pass's own placements."""
    r = syms.lookup(sym.name)
    if r is not None:
        return r
    if sym.sec > 0:
        if sym.sec in placed:
            return placed[sym.sec] + sym.value
        if co.secs[sym.sec].name.startswith(".rmc_"):
            raise ForeignChunk(co.secs[sym.sec].name)
        raise LinkError("section %d (%s) was never placed" % (sym.sec, co.secs[sym.sec].name))
    if sym.cls == 2:
        if helper_rva:
            r = helper_rva(sym.name)
            if r is not None:
                return r
        raise LinkError("unresolved symbol " + sym.name)
    raise LinkError("symbol %s: unsupported (section %d class %d)" % (sym.name, sym.sec, sym.cls))


def apply(co, sec, data, at_rva, placed, syms, image_base, helper_rva=None):
    """Return (patched bytes, [rva of every 64-bit absolute field]) for section `sec` placed at at_rva."""
    b = bytearray(data)
    absolute = []
    for off, si, typ in sec.relocs:
        try:
            s = sym_rva(co, co.syms[si], placed, syms, helper_rva)
        except ForeignChunk:
            continue
        p = at_rva + off
        if typ == "ADDR64":
            v = struct.unpack_from("<q", b, off)[0] + image_base + s
            struct.pack_into("<Q", b, off, v & 0xFFFFFFFFFFFFFFFF)
            absolute.append(p)
        elif typ == "ADDR32NB":
            v = struct.unpack_from("<i", b, off)[0] + s
            struct.pack_into("<I", b, off, v & 0xFFFFFFFF)
        elif typ in BIAS:
            v = struct.unpack_from("<i", b, off)[0] + s - (p + 4 + BIAS[typ])
            if not -2 ** 31 <= v < 2 ** 31:
                raise LinkError("rel32 out of range at %#x to %s" % (p, co.syms[si].name))
            struct.pack_into("<i", b, off, v)
        else:
            raise LinkError("unsupported relocation %s against %s" % (typ, co.syms[si].name))
    return bytes(b), absolute
