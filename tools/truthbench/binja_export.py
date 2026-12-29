"""Export Binary Ninja Pseudo C to the text-only Truthbench engine format."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile


def pseudo_c(fn):
    from binaryninja.lineardisassembly import LinearViewCursor, LinearViewObject
    if fn.hlil is None or fn.language_representation("Pseudo C") is None:
        raise ValueError("Pseudo C unavailable")
    cursor = LinearViewCursor(LinearViewObject.single_function_language_representation(fn, language="Pseudo C"))
    cursor.seek_to_begin()
    lines = []
    while True:
        lines.extend("".join(t.text for t in row.contents.tokens) for row in cursor.lines)
        if not cursor.next():
            break
    body = "\n".join(lines).strip()
    if "{" not in body or "}" not in body:
        raise ValueError("missing function body")
    return body + "\n"


def export(bv, rvas, out, render=pseudo_c):
    base = bv.start
    native = {fn.start - base for fn in bv.functions}
    (out / "native.txt").write_text("".join(f"0x{x:X}\n" for x in sorted(native)))
    for rva in rvas:
        if rva not in native:
            bv.create_user_function(base + rva)
    bv.update_analysis_and_wait()
    symbols = {fn.name: fn.start for fn in bv.functions}
    (out / "syms.json").write_text(json.dumps(symbols, sort_keys=True))
    (out / "text").mkdir()
    failures = {}
    for rva in rvas:
        try:
            fn = bv.get_function_at(base + rva)
            if fn is None:
                raise ValueError("no function at requested start")
            text = render(fn)
        except Exception as exc:
            failures[f"{rva:X}"] = str(exc)
            continue
        (out / "text" / f"{rva:08X}.c").write_text(text, encoding="utf8")
    if len(failures) == len(rvas):
        raise RuntimeError(f"No functions rendered: {next(iter(failures.values()), 'empty request')}")
    return dict(requested=len(rvas), rendered=len(rvas) - len(failures), failures=failures)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("exe", "rvas", "out"):
        p.add_argument("--" + arg, type=Path, required=True)
    a = p.parse_args()
    try:
        import binaryninja as bn
    except ImportError:
        p.error("Set BINJA_PY to a Python interpreter with the Binary Ninja headless API")
    rvas = sorted({int(line.split()[0], 16) for line in a.rvas.read_text().splitlines() if line.strip()})
    if a.out.exists():
        p.error("output exists, choose a fresh directory")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.out.parent) as tmp:
        dest = Path(tmp) / "export"
        dest.mkdir()
        with bn.load(str(a.exe)) as bv:
            report = export(bv, rvas, dest)
        report.update(version=str(bn.core_version()), sha256=hashlib.sha256(a.exe.read_bytes()).hexdigest(),
                      language="Pseudo C")
        (dest / "manifest.json").write_text(json.dumps(report, indent=2))
        dest.rename(a.out)
    print(f"Binary Ninja rendered {report['rendered']}/{len(rvas)}")


if __name__ == "__main__":
    main()
