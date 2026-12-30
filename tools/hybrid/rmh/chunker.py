"""chunker: cut a function's block list into chunks that fit the available spans, then verify with the real assembler."""
from .emitasm import render, sec_name
from .coff import Coff
from .toolchain import asm_text_to_obj

JMP = 5


def greedy(f, sizes, caps):
    """Contiguous chunks. caps[k] = bytes available for chunk k (the last chunk is unbounded when caps runs out)."""
    n, parts, i, k = len(f.blocks), [], 0, 0
    while i < n:
        cap = caps[k] if k < len(caps) else None
        if cap is None:
            parts.append((i, n))
            break
        used, best_any, best_term = 0, None, None
        for j in range(i, n):
            used += sizes[j]
            need = used + (0 if j == n - 1 or f.blocks[j].terminal else JMP)
            if need > cap:
                break
            best_any = (j + 1, need)
            if f.blocks[j].terminal or j == n - 1:
                best_term = (j + 1, need)
        pick = best_any
        if best_term and best_any and best_any[1] - best_term[1] <= max(24, cap // 5):
            pick = best_term             # a cut after an unconditional terminator costs no jmp
        if pick is None:
            return None                  # not even one block fits this span
        parts.append((i, pick[0]))
        i = pick[0]
        k += 1
    return parts


def chunk_sizes(co, fi, nparts):
    out = []
    for ci in range(nparts):
        s = co.section(sec_name(fi, ci))
        out.append(s[0].size if s else 0)
    return out


def plan_split(funcs, fi, rest, sizes, caps, workdir, tag, rounds=24):
    """Partition function fi against caps (bytes per bounded chunk) and prove every chunk fits by assembling it.
    Returns (parts, coff object, actual sizes) or None."""
    f = funcs[fi]
    eff = list(caps)
    for r in range(rounds):
        parts = greedy(f, sizes[fi], eff)
        if parts is None:
            return None
        text, _ = render(funcs, rest, {fi: parts})
        co = Coff(asm_text_to_obj(text, workdir, "%s_r%d" % (tag, r)))
        act = chunk_sizes(co, fi, len(parts))
        over = [(k, act[k] - caps[k]) for k in range(min(len(parts), len(caps))) if act[k] > caps[k]]
        if not over:
            return parts, co, act
        for k, d in over:
            eff[k] -= d
    return None
