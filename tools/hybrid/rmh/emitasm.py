"""emitasm: write assembly for chosen chunks of a parsed function; read back sizes from the assembled object."""
from .asmparse import parse_asm
from .coff import Coff
from .toolchain import asm_text_to_obj


def block_lines(b, seh_prefix, seh_log):
    out = ["%s:" % l for l in b.labels]
    for kind, s in b.items:
        if kind == "ins":
            out.append("\t" + s)
        elif seh_prefix is not None:
            lab = "%s%d" % (seh_prefix, len(seh_log))
            seh_log.append(s)
            out.append("%s:" % lab)
    return out


def sec_name(fi, ci):
    return ".rmc_%d_%d" % (fi, ci)


def render(funcs, rest, parts, probe=False):
    """parts: {func index: [(first block, last block+1), ...]}  (default: one chunk with everything).
    Returns (asm text, {func index: [seh directive texts]}).  probe=True: one .text section, a label per block."""
    out, seh = ["\t.text"], {}
    for fi, f in enumerate(funcs):
        chunks = parts.get(fi) or [(0, len(f.blocks))]
        seh[fi] = []
        if probe:
            out.append("\t.globl\t%s" % f.name)
            out.append("%s:" % f.name)
        for ci, (a, z) in enumerate(chunks):
            if not probe:
                out.append('\t.section\t%s,"xr"' % sec_name(fi, ci))
                if ci == 0:
                    out += ["\t.globl\t%s" % f.name, "%s:" % f.name]
            for bi in range(a, z):
                b = f.blocks[bi]
                if probe:
                    out.append("rmblk_%d_%d:" % (fi, bi))
                out += block_lines(b, "rmseh_%d_" % fi if (ci == 0 and bi == 0) or probe else None, seh[fi])
            last = f.blocks[z - 1]
            if not probe and z < len(f.blocks) and last.term in ("fall", "jcc"):
                out.append("\tjmp\t%s" % f.blocks[z].labels[0])
        # a chunk that ends the function by falling off the end needs nothing
    out += rest
    return "\n".join(out) + "\n", seh


def probe_sizes(funcs, rest, workdir, tag):
    """Block sizes (bytes) of every function assembled whole: {fi: [size per block]} and total per function."""
    text, _ = render(funcs, rest, {}, probe=True)
    co = Coff(asm_text_to_obj(text, workdir, tag))
    sizes = {}
    text_sec = co.section(".text")[0]
    for fi, f in enumerate(funcs):
        offs = [co.by_name["rmblk_%d_%d" % (fi, bi)].value for bi in range(len(f.blocks))]
        end = co.by_name[f.name].value
        total_end = offs[-1] + 0
        nxt = co.by_name[funcs[fi + 1].name].value if fi + 1 < len(funcs) else text_sec.size
        bounds = offs + [nxt]
        sizes[fi] = [bounds[i + 1] - bounds[i] for i in range(len(offs))]
        f.entry_off = end
    return sizes
