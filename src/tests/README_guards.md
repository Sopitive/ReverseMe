# `guards` verification harnesses

These four scripts are the checks that were run against
`HaloSimulation_tag_release.dll` when `guards` (alias `whynot`) was built. They
exist because the failure modes this verb must avoid are not the kind a unit test
catches: the question is whether the tool tells the TRUTH about control flow, and
the historical bug it was written in response to was a dropped `jne` that
inverted a reading and cost real debugging time.

Each script writes a `.txt` next to itself and needs the DLL path set at the top
(edit `DLL=` if your copy lives elsewhere).

| script | what it proves |
|---|---|
| `guards_sweep.bat` | Runs `guards` over 20 assorted functions. Every run must exit 0, and **every `unknown` predicate must be followed by a `why unknown:` line** - that is the anti-invention invariant. Check with: count of `unknown (` minus count of `why unknown:` must be 0. |
| `guards_branch_xcheck.bat` | For each function, compares the conditional-branch count in the `guards` decode audit against the count of `jcc` mnemonics from the INDEPENDENT `func --raw` decoder. They must match, or `guards` must have declared the address mid-function. This is the direct regression test for "a branch was silently dropped". |
| `guards_e2e.bat` | Every invocation path a user actually takes: resolution by synthetic `sub_<VA>` name, by full VA, a deliberately bad name (must exit 1 cleanly, not crash), `--from` with no call path (must say so honestly rather than imply absence of any path), `--depth` truncation (must be announced with counts), and `--no-noop`. Also emits JSON in every mode for a parser check. |
| `guards_cross_tool_pivot.bat` | Takes the field offsets and global RVAs that `guards` printed, and pastes them into the exact verbs `guards` tells the user to pivot to (`fieldwrite`, `readstatic`, `dataxref`) plus `reach`. If those commands do not run as printed, the cross-reference advice in the output is a lie. |

## The invariants, stated plainly

1. **No branch is ever silently dropped.** Every run prints a decode audit with
   counts of conditional / unconditional / indirect branches, calls and rets.
   Decode failures, unresolved computed jumps, instruction-cap truncation,
   estimated (non-`.pdata`) bounds and mid-function entry are each reported
   explicitly.
2. **Polarity is checkable by hand.** Each predicate prints the raw bytes of BOTH
   the compare and the branch, plus whether the required edge is the taken or the
   fall-through one. A reader can verify the tool against the disassembly without
   trusting it.
3. **Nothing is invented.** A predicate that cannot be determined prints
   `unknown` together with the reason. A guess would be worse than a gap.
4. **MUST and MAY are never conflated.** Only branches that DOMINATE the call are
   reported as preconditions; dominating branches whose two edges both reach the
   call are listed separately as non-constraining, and the rest are counted as
   MAY-hold.
5. **Absence is a reportable result.** `WHAT GATES <fn>` is exhaustive over the
   decoded CFG, so "the condition you expected is not there" is an answer, not a
   hole - bounded only by what the audit says was not decoded.

## Known-good expectations

- `guards ... 0x4C13E0 --from 0x55C720` must show `[rdi+0x10] != 0x4`
  (`3C 04` cmp al,4, `je` NOT taken) and `([r13+0x4330] & 0x1) == 0`
  (`41 F6 85 30 43 00 00 01` test, `75 2D` jne NOT taken). Both polarities
  matter; getting either backwards is the historical failure.
- `0x300CC0` is a 12-byte STUB with no `.pdata` entry and must be flagged as one,
  pointing at `0x300CD0`; the body's early-outs are the game-mode byte at
  `[rdx+0x10]` and a variant compare, with **no** player/unit/spawn precondition.
- `0x51BF00` is gated on bit0 of `[r9+0x80]`.
