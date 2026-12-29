#!/usr/bin/env python3
"""arityshort.py <arity-log> -- gate for the short-indirect-call family: dc's REVERSEME_DC_ARITY_LOG lists every indirect
call it resolved with FEWER arguments than the argument registers that call site sets right before it (`mov r8, rdx;
call rax` printed 2-ary). A table in writable data filled at run time (sub_180145418 -> sub_1802252BC) passed garbage in
r8 and the rebuilt game crashed spawning the player. Lines: <fn rva> <call ip> <args> <set regs> <table|summary|guess>.
Must report 0."""
import sys, collections
rows = [l.split() for l in open(sys.argv[1])] if len(sys.argv) > 1 else []
rows = [r for r in rows if len(r) >= 5]
uniq = {(r[0], r[1]): r for r in rows}
by = collections.Counter(r[4] for r in uniq.values())
print(f"indirect calls passing fewer arguments than their call site sets: {len(uniq)} ({dict(by)})")
for r in list(uniq.values())[:15]: print("  fn 0x%s call 0x%s: %s args, %s set (%s)" % tuple(r[:5]))
sys.exit(1 if uniq else 0)
