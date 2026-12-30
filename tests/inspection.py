"""Run with python3 tests/inspection.py after building the CLI."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
RM = ROOT / "build/reverseme"
sys.path.insert(0, str(ROOT / "tools/truthbench"))
import binja_export


class Inspection(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.d = Path(self.temp.name)
        self.dll = self.d / "example.dll"
        self.env = dict(os.environ, REVERSEME_ROOT=str(self.d))
        self.env.pop("REVERSEME_ANNOT_DIR", None)
        (self.d / "example.c").write_text("""
        __declspec(dllexport) int sample(unsigned a, int b) {
            if (a == 7) return b + 42;
            return a * b - 10;
        }""")
        self.call("clang", "--target=x86_64-pc-windows-msvc", "-O1", "-c", "example.c", "-o", "example.obj")
        self.call("lld-link", "/dll", "/noentry", "/nodefaultlib", "/out:example.dll", "example.obj")

    def call(self, *args, fail=False):
        p = subprocess.run(args, env=self.env, cwd=self.d, capture_output=True, text=True)
        self.assertEqual(bool(p.returncode), fail, (args, p.stderr, p.stdout[:300]))
        return p.stdout

    def func(self, *args, **kw):
        return self.call(RM, "func", self.dll.name, "0x1000", "--dll", self.dll, "--no-class", *args, **kw)

    def test_stages(self):
        stages = "ssa,calls,opt1,cookie,narrow1,signature,final"
        graphs = list(map(json.loads, self.func("--workflow=" + stages).splitlines()))
        self.assertEqual([g["stage"] for g in graphs], stages.split(","))
        for g in graphs:
            ids = {b["id"] for b in g["blocks"]}
            self.assertIn(g["entry"], ids)
            for b in g["blocks"]:
                self.assertTrue(set(b["successors"]) <= ids)
            opt = "--ir=" + g["stage"]
            lines = list(map(json.loads, self.func(opt, "--linemap").splitlines()))
            rows = [x for x in lines if x["t"] == "line"]
            self.assertTrue(any(x.get("insns") for x in rows))
            self.assertGreater(lines[0]["stats"]["mapped_lines"], 0)
            self.assertEqual([x["text"] for x in rows], self.func(opt).splitlines())
        self.assertEqual(self.func("--ir"), self.func("--ir=final"))
        self.assertNotEqual(self.func("--ir=ssa"), self.func("--ir"))
        self.func("--ir=bogus", fail=True)

    def test_inputs(self):
        plain = self.func()
        self.assertIn("a1", plain)
        out = self.func("--assume=a1=7,a2=0x4")
        self.assertIn("// Assumed", out)
        self.assertRegex(out, r"return (46|0x2[Ee]);")
        self.assertRegex(self.func("--assume=a1=5,a2=4"), r"return (10|0x[Aa]);")
        self.assertEqual(plain, self.func())
        for value in ("a3=1", "a1=3,a1=4", "a1=0x100000000", "a1=-1", "a1=1,", ""):
            self.func("--assume=" + value, fail=True)
        self.func("--ir=ssa", "--assume=a1=2", fail=True)

    def test_branch_specialization(self):
        (self.d / "branch.c").write_text("""
        __declspec(dllexport) int branch(unsigned a, int b, volatile int *out) {
            if (a == 7) { *out = b; return 32; }
            if (a == 9) { *out = b * 2; return 33; }
            return 0;
        }""")
        self.call("clang", "--target=x86_64-pc-windows-msvc", "-O1", "-c", "branch.c", "-o", "branch.obj")
        self.call("lld-link", "/dll", "/noentry", "/nodefaultlib", "/out:branch.dll", "branch.obj")
        self.dll = self.d / "branch.dll"
        for value, expected in [(7, 32), (9, 33), (10, 0)]:
            out = self.func(f"--assume=a1={value}")
            self.assertNotIn("if (", out)
            self.assertRegex(out, f"return ({expected}|0x{expected:X});")
            self.assertEqual("*a3 =" in out, value != 10)

    def test_repl(self):
        prefix = f"func {self.dll.name} 0x1000 --dll {self.dll} --linemap"
        commands = [prefix, prefix + " --assume=a1=7", prefix + " --ir=ssa", prefix]
        p = subprocess.run([RM, "repl", "--rpc"], env=self.env, cwd=self.d,
                           input="\n".join(commands) + "\n", capture_output=True, text=True, check=True)
        chunks = p.stdout.split("\x01RM_REPL_DONE ok")
        views = [[x for x in chunk.splitlines() if x.startswith("{")] for chunk in chunks]
        self.assertEqual(views[0], views[3])
        self.assertIn("Assumed", "".join(views[1]))
        self.assertIn("// fn 0x", "".join(views[2]))

    def test_archive(self):
        archive = self.d / "shared.sqlite"
        def project(name):
            self.env["REVERSEME_ROOT"] = str(self.d / name)
        def types(*args):
            return self.call(RM, "types", self.dll.name, *args, "--dll", self.dll)
        def put(field):
            (self.d / "user.h").write_text(f"struct Point {{ int {field}; }};")
            types("import", "user.h")
        def sync(action, *args, **kw):
            return self.call(sys.executable, ROOT / "tools/type_archive.py", action, archive, self.dll, *args, **kw)
        project("a")
        put("x")
        sync("push", "--apply")
        project("b")
        sync("pull")
        self.assertFalse(json.loads(types("user-header", "--json"))["structs"])
        sync("pull", "--apply")
        self.assertIn("Point", types("user-header"))
        put("y")
        project("a")
        put("z")
        sync("push", "--apply")
        project("b")
        sync("pull", "--apply", fail=True)
        self.assertIn(" y;", types("user-header"))

    def test_archive_merge(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import type_archive
        a, b = ("structs", "A"), ("structs", "B")
        self.assertEqual(type_archive.merge({a: 1, b: 1}, {a: 2, b: 1}, {a: 1, b: 3}), {a: 2, b: 3})
        with self.assertRaises(ValueError):
            type_archive.merge({a: 1}, {}, {a: 3})

    def test_scorecard(self):
        base = 0x140000000
        fn = SimpleNamespace(start=base+4096, name="sample")
        bv = SimpleNamespace(start=base, functions=[fn], create_user_function=lambda va: None,
                             update_analysis_and_wait=lambda: None, get_function_at=lambda va: fn if va == fn.start else None)
        report = binja_export.export(bv, [4096, 8192], self.d, lambda f: "int32_t sample(uint32_t x) { return x; }")
        self.assertEqual(report["rendered"], 1)
        sig = dict(params=[dict(name="x", kind="int", size=4, signed=False)],
                   ret=dict(name="int", kind="int", size=4, signed=True))
        row = dict(sig=sig, calls=[], imports=[], icalls=[], structs={}, name="sample")
        (self.d / "truth.json").write_text(json.dumps({"1000": row, "2000": row}))
        (self.d / "eq").write_text('{"rva":4096,"cls":"eq"}\n')
        self.call(sys.executable, ROOT / "tools/truthbench/bench.py", "--corpus", "fixture", "--truth", "truth.json",
                  "--engine", "dc=.", "--engine", "binja=.", "--native", "binja=native.txt", "--eq", "dc=eq",
                  "--worklists", "lists", "--json", "scores")
        scores = json.loads((self.d / "scores").read_text())["metrics"]
        self.assertEqual(scores["rendered"]["binja"]["value"], .5)
        self.assertEqual(scores["native_start"]["binja"]["value"], .5)
        self.assertEqual(scores["sig_param_sign"]["binja"]["value"], 1)
        self.assertNotIn("binja", scores["equivalent"])
        self.assertEqual(scores["eq_all_compile"]["dc"]["value"], 1)

        # Exercise run.sh's engine wiring with two cached fixture exports.
        for level in ("O2", "O1"):
            exe = self.d / level / f"truthbench_{level}.exe"
            exe.parent.mkdir()
            exe.write_bytes(level.encode())
            cache = self.d / hashlib.sha256(exe.read_bytes()).hexdigest()[:16]
            engine = cache / "eng_binja"
            (engine / "text").mkdir(parents=True)
            for name in ("native.txt", "syms.json", "text/00001000.c"):
                (engine / name).write_bytes((self.d / name).read_bytes())
            (engine / "manifest.json").write_text(json.dumps(report))
            for name in ("facts.json", "argtypes.json"):
                (cache / name).write_text("{}")
            (cache / "truth.json").write_bytes((self.d / "truth.json").read_bytes())
        self.env.update(TRUTHBENCH_SKIP_BUILD="1", TRUTHBENCH_CACHE=str(self.d),
                        TRUTHBENCH_OUT=str(self.d), TRUTHBENCH_PY=sys.executable)
        self.call("bash", ROOT / "tools/truthbench/run.sh", "--engines", "binja", "--json", "run.json")
        summary = json.loads((self.d / "run.json").read_text())
        self.assertEqual(summary["functions"], 4)
        self.assertNotIn("equivalent", summary["metrics"])


if __name__ == "__main__":
    unittest.main()
