"""plan: decide HOW each takeover function is placed. Three strategies, tried in order, automatically:

  inplace       the recompiled function (plus any of its own trailing padding it needs) fits where the
                original lived -- same entry address, no jmp at all.
  continuation  the recompiled function doesn't fit, but its first basic blocks do: that head stays at the
                original address and falls through into a jmp (emitted by emitasm/the assembler as an
                ordinary inter-section relocation) to the rest, which lives in the appended `.rmx` section.
  hook          not even the function's first basic block fits in the original span: the entry becomes a
                5-byte jmp straight to the whole recompiled body in `.rmx`; nothing of the original is kept.

A function first goes through classify.classify(); any refusal there means plan_unit() is never called for it
(span-too-small, needs-eh, interior-entry, ...). What's here only chooses AMONG the three placements for a
function classify.py already allowed. build.py re-assembles the chosen chunks again on its own (it needs the
`.seh_*` directives this pass's trial objects don't keep), so all this needs from assembling is each chunk's
SIZE -- which chunker.plan_split already proves by assembling, so plan_unit reuses that object directly.

Space is not reused from existing code caves yet (caves.py decodes them; nothing here calls Pool.take()).
Every overflow chunk goes to the newly appended `.rmx` section instead. That is correct -- it never writes
outside space this run owns -- just not as compact as the design allows; docs/HYBRID.md says so."""
from .areas import Placement
from .chunker import plan_split
from .coff import Coff
from .emitasm import render, probe_sizes
from .toolchain import asm_text_to_obj
from .unit import Chunk, STRATEGY_INPLACE, STRATEGY_CONTINUATION, STRATEGY_HOOK, STATUS_CANDIDATE, STATUS_PLANNED


def probe(funcs, rest, workdir, tag):
    """Sizes for every function in one shared list, assembled together once (emitasm.probe_sizes)."""
    return probe_sizes(funcs, rest, workdir, tag)


def plan_unit(unit, funcs, rest, sizes, rmx, workdir, tag):
    """Fill in unit.strategy / unit.chunks. `unit.fi` indexes `funcs`/`sizes`; `unit.original_span` (bytes
    available at `unit.rva` with no jmp at all) must already be set. Stashes `funcs`/`rest` on the unit
    itself -- build.py re-renders per-unit, by the unit's OWN pair, not a project-wide shared one: a project
    build compiles each class's source separately (its own clang invocation, its own COFF symbol numbering),
    so two classes' units must never be re-rendered against each other's funcs/rest."""
    unit.funcs, unit.rest = funcs, rest
    f = funcs[unit.fi]
    fi, span = unit.fi, unit.original_span
    result = plan_split(funcs, fi, rest, sizes, [span], workdir, tag + "_p%d" % fi)

    if result is not None:
        parts, co, act = result
        if len(parts) == 1:
            unit.strategy = STRATEGY_INPLACE
            descs = [(parts[0], "abs")]
        else:
            unit.strategy = STRATEGY_CONTINUATION
            descs = [(parts[0], "abs")] + [(p, "rmx") for p in parts[1:]]
    else:
        # not even the first block fits in `span`: relocate the whole function, one unbounded chunk
        parts = [(0, len(f.blocks))]
        text, _ = render(funcs, rest, {fi: parts})
        co = Coff(asm_text_to_obj(text, workdir, tag + "_h%d" % fi))
        unit.strategy = STRATEGY_HOOK
        descs = [(parts[0], "rmx")]

    unit.chunks = []
    for ci, (blocks, where) in enumerate(descs):
        sec = co.section(".rmc_%d_%d" % (fi, ci))
        size = sec[0].size if sec else 0
        if where == "abs":
            placement = Placement("abs", unit.rva)
        else:
            off = rmx.alloc(size, align=16, tag="%s chunk %d" % (unit.name, ci))
            placement = Placement("rmx", off)
        c = Chunk(blocks, placement, ".rmc_%d_%d" % (fi, ci))
        c.size = size
        unit.chunks.append(c)
    unit.status = STATUS_PLANNED


def plan_all(units, funcs, rest, sizes, rmx, workdir, tag):
    """plan_unit() over every classify.py-passed unit (anything not STATUS_CANDIDATE -- already refused -- is
    left alone)."""
    for u in units:
        if u.status == STATUS_CANDIDATE:
            plan_unit(u, funcs, rest, sizes, rmx, workdir, tag)
