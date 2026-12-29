#!/usr/bin/env python3
"""tools/pool/bundle.py IN_DIR OUT.rmpool -- merge the pool files seed.sh writes into the one bundled with ReverseMe.

One line per (code hash, name): the same body built by several toolsets or options is kept once. Automatic names are
dropped. The result is what `reverseme pool <m> pull` looks in besides the user's own pool folders (sigs/pool/).
"""
import json, pathlib, re, sys

AUTO = re.compile(r"^(sub|fn|nullsub|j_sub|loc|unknown)_[0-9A-Fa-f]+$")


def main() -> int:
    src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    rows, builds, fmt = {}, [], 1
    for f in sorted(src.glob("*.rmpool")):
        with f.open(encoding="utf-8") as fh:
            for line in fh:
                v = json.loads(line)
                if "rmpool" in v:
                    fmt = max(fmt, v["rmpool"]); builds.append(v["as"].removeprefix("seed:")); continue
                if v.get("t") != "f" or AUTO.match(v["name"]):
                    continue
                rows.setdefault((v["k"], v["name"]), {k: v[k] for k in ("t", "k", "len", "str", "name", "conf", "ck") if k in v})
    head = {"rmpool": fmt, "module": "bundled", "sha256": "0" * 64, "as": "ReverseMe", "builds": builds}
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="\n") as fh:
        for v in [head, *(rows[k] for k in sorted(rows))]:
            fh.write(json.dumps(v, separators=(",", ":"), ensure_ascii=False) + "\n")
    print(f"{out}: {len(rows)} names, {len({k for k, _ in rows})} function keys, {out.stat().st_size / 1e6:.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
