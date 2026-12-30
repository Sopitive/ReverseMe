"""toolchain: the clang invocations (same target flags as `emit`'s Makefile) and small helpers."""
import hashlib
import os
import subprocess
import tempfile

TARGET = ["-target", "x86_64-pc-windows-msvc", "-msse4.2", "-mpopcnt"]
LANG = ["-fms-extensions", "-std=gnu17", "-flax-vector-conversions=all", "-fno-builtin", "-fwrapv",
        "-fno-strict-aliasing", "-fno-delete-null-pointer-checks", "-w", "-g0"]
# hybrid code must be position-fixed C with no runtime of its own (no stack protector, no probes we cannot
# bind), and MUST have real x64 unwind data on every function, even a leaf: emitasm/build.py key a function's
# prologue and its `.rmc_*` chunk boundaries off the `.seh_proc`/`.seh_*` directives this emits, and the
# original module -- MSVC-built -- always has one too, so an un-annotated function would be a mismatch, not
# a saving
CODEGEN = ["-fno-stack-protector", "-fasynchronous-unwind-tables"]


class ToolError(Exception):
    pass


def clang_bin():
    return os.environ.get("RM_CLANG", "clang")


def run(cmd, cwd=None, timeout=300):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        raise ToolError((p.stderr or p.stdout).strip()[:3000])
    return p.stdout


def c_to_asm(src, inc_dirs, opt, out_s, extra=()):
    cmd = [clang_bin(), "-S"] + TARGET + LANG + CODEGEN + [opt]
    for d in inc_dirs:
        cmd += ["-I", d]
    run(cmd + list(extra) + [src, "-o", out_s])
    return open(out_s).read()


def asm_to_obj(s_path, o_path):
    run([clang_bin(), "-x", "assembler", "-c", "-target", "x86_64-pc-windows-msvc", s_path, "-o", o_path])


def asm_text_to_obj(text, workdir, tag):
    os.makedirs(workdir, exist_ok=True)
    sp, op = os.path.join(workdir, tag + ".s"), os.path.join(workdir, tag + ".o")
    with open(sp, "w") as f:
        f.write(text)
    asm_to_obj(sp, op)
    return open(op, "rb").read()


def sha(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p if isinstance(p, bytes) else str(p).encode())
        h.update(b"\0")
    return h.hexdigest()[:16]
