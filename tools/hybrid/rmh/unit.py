"""unit: the placement record for one function under takeover -- what plan.py decides, build.py applies, verify.py
checks. Everything here is a plain data holder; the logic that fills it in lives in plan.py."""


class Chunk:
    """One contiguous run of a function's blocks, going to one place in the patched image."""
    def __init__(self, blocks, placement, sec_name):
        self.blocks = blocks            # (first block index, last+1) into the function's parsed Func
        self.placement = placement      # an areas.Placement: where this chunk's bytes end up
        self.sec_name = sec_name        # the COFF section emitasm gave this chunk (".rmc_<fi>_<ci>")
        self.size = None                # filled in once the object is assembled (chunker.chunk_sizes)
        self.data = None                # final patched bytes, filled in by build.py
        self.rva = None                 # resolved placement.resolve(areas), filled in once areas have a base


STRATEGY_INPLACE, STRATEGY_CONTINUATION, STRATEGY_HOOK = "inplace", "continuation", "hook"

# why a function could not be taken over at all (classify.py reasons short-circuit here)
STATUS_CANDIDATE = "candidate"        # classify.py passed it; not planned yet
STATUS_REFUSED = "refused"
STATUS_PLANNED = "planned"            # placement chosen, not yet built
STATUS_BUILT = "built"                # bytes computed and (if --apply) written into the working copy
STATUS_VERIFIED = "verified"          # passed byte-diff + unwind + load-and-call
STATUS_FAILED = "failed"              # planned or built but a later step rejected it


class Unit:
    """One function's takeover record."""
    def __init__(self, fi, rva, name, size):
        self.fi = fi                  # index into THIS unit's `funcs` list (below) -- each unit owns its pair,
                                       # not a list shared project-wide, so units from different classes (each
                                       # its own clang invocation, its own COFF symbol numbering) never collide
        self.funcs = None              # the asmparse.Func list this unit's `fi` indexes (set by whoever classifies it)
        self.rest = None                # that same compile's non-.rmc_* lines (asmparse.parse_asm's second return)
        self.class_name = None          # which project class this came from (None outside a project)
        self.rva = rva                # original module RVA (also the symbol other code already calls)
        self.name = name
        self.size = size              # original function size, from `reverseme funcs`/.pdata
        self.source = "lift"          # "lift" (auto, must prove equivalent) or "edit" (user-changed, must build+load)

        self.strategy = None
        self.chunks = []              # Chunk list, in function order (chunk 0 starts at `rva`)
        self.reason = []              # classify.py refusals, or a build/verify failure note
        self.status = STATUS_CANDIDATE
        self.original_span = None     # bytes available at `rva` with no jmp at all (pad end - rva)
        self.seh_log = []              # chunk 0's raw ".seh_*" directive texts, in order (build.py fills this in)

        self.original_bytes = None    # rva .. pad, before patching (kept for byte-diff / revert)
        self.unwind_bytes = None      # new UNWIND_INFO for the primary piece
        self.unwind_placement = None  # areas.Placement for unwind_bytes if it didn't fit the old slot in place
        self.chain_entries = []       # (begin, end, unwind_rva) RUNTIME_FUNCTION rows for continuation/hook chunks

    def refuse(self, reasons):
        self.reason = list(reasons)
        self.status = STATUS_REFUSED

    def fail(self, why):
        self.reason.append(("build-failed", why))
        self.status = STATUS_FAILED

    @property
    def ok(self):
        return self.status not in (STATUS_REFUSED, STATUS_FAILED)

    def describe(self):
        if self.status == STATUS_REFUSED:
            return "%-24s refused: %s" % (self.name, "; ".join("%s (%s)" % r for r in self.reason))
        parts = "+".join(str(c.size) for c in self.chunks)
        return "%-24s %-12s %d -> %s bytes in %d chunk(s) [%s]" % (
            self.name, self.strategy, self.size, parts, len(self.chunks), self.status)
