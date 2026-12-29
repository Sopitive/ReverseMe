"""project: a persistent hybrid takeover project -- functions grouped into user-named CLASSES, each class
one shared, hand-editable source file (several functions per file, as in real source), tracked across runs
so functions accumulate instead of being specified fresh on every call. See docs/HYBRID.md "Project layout".

A function must belong to a class, and a class must exist before a function can be added to it -- there is
no way to add a "loose" function with no class. A class is just a name you choose (a real C++ class/struct
name if the function is a method and you know it, or any name that groups them sensibly otherwise); nothing
here requires or checks RTTI.

On disk:
    <project>/
      project.json         {"module": "<name>", "module_path": "<resolved path, read-only, never written>"}
      rvas.txt              every function's RVA ever added, one hex value per line, union across ALL classes
      decomp/                one shared `decompile-all` + `emit` tree over rvas.txt (externs.h, prelude.h,
                              syms.tsv, src/<RVA bucket>.c -- regenerated over the FULL list on every add, so
                              every class's functions always agree on one set of globals/imports/prototypes)
      classes/
        <name>/
          class.json         {"name": ..., "description": ..., "functions": ["Fn1", "Fn2", ...]}
          src.c               hand-editable; #include "externs.h" (built with -I <project>/decomp) plus one
                              function body per name in class.json's list, auto-appended the first time
                              (never touched again by this tool after that -- it is the user's file)

The path to a full decompile project: `decomp/` already IS a real `emit` tree; once enough functions have
been added that `rvas.txt` covers most of the module, drop --list (emit the whole module) and move on to
`emit --link` / a full rebuild, with each class's src.c as that tree's per-function overrides."""
import json
import os
import re
import subprocess

from .peimg import PE
from .symbols import read_funcs


class ProjectError(Exception):
    pass


def _read_json(path, default=None):
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return default


def _write_json(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")


class ClassGroup:
    def __init__(self, project, name):
        self.project = project
        self.name = name
        self.dir = os.path.join(project.dir, "classes", name)

    @property
    def meta_path(self):
        return os.path.join(self.dir, "class.json")

    @property
    def src_path(self):
        return os.path.join(self.dir, "src.c")

    def exists(self):
        return os.path.isdir(self.dir)

    def load(self):
        return _read_json(self.meta_path, {"name": self.name, "description": "", "functions": []})

    def save(self, meta):
        _write_json(self.meta_path, meta)

    def functions(self):
        return self.load()["functions"]


class Project:
    def __init__(self, directory):
        self.dir = os.path.abspath(directory)

    # ---- paths
    @property
    def meta_path(self):
        return os.path.join(self.dir, "project.json")

    @property
    def rvas_path(self):
        return os.path.join(self.dir, "rvas.txt")

    @property
    def decomp_dir(self):
        return os.path.join(self.dir, "decomp")

    @property
    def classes_dir(self):
        return os.path.join(self.dir, "classes")

    def exists(self):
        return os.path.exists(self.meta_path)

    def load(self):
        meta = _read_json(self.meta_path)
        if meta is None:
            raise ProjectError("no project at %s (run `init` first)" % self.dir)
        return meta

    # ---- lifecycle
    def init(self, module_name, module_path):
        if self.exists():
            raise ProjectError("a project already exists at %s" % self.dir)
        os.makedirs(self.dir, exist_ok=True)
        os.makedirs(self.classes_dir, exist_ok=True)
        _write_json(self.meta_path, {"module": module_name, "module_path": os.path.abspath(module_path)})
        open(self.rvas_path, "a").close()

    def class_names(self):
        if not os.path.isdir(self.classes_dir):
            return []
        return sorted(n for n in os.listdir(self.classes_dir) if os.path.isdir(os.path.join(self.classes_dir, n)))

    def get_class(self, name):
        return ClassGroup(self, name)

    def add_class(self, name, description=""):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ProjectError("class name %r must look like a C identifier" % name)
        c = self.get_class(name)
        if c.exists():
            raise ProjectError("class %r already exists" % name)
        os.makedirs(c.dir, exist_ok=True)
        c.save({"name": name, "description": description, "functions": []})
        with open(c.src_path, "w") as f:
            f.write('/* %s/src.c -- class "%s"%s. Functions are appended here once, on first `add`; this\n'
                    ' * file is yours after that -- edit freely. Built with -I <project>/decomp, so externs.h,\n'
                    ' * prelude.h and types.h (if any) resolve as plain includes. */\n'
                    '#include "externs.h"\n\n' % (name, name, (": " + description) if description else ""))
        return c

    def find_class_of(self, function_name):
        """Which class (if any) already has this function -- a function belongs to exactly one."""
        for name in self.class_names():
            if function_name in self.get_class(name).functions():
                return name
        return None

    def all_rvas(self):
        if not os.path.exists(self.rvas_path):
            return []
        return [l.strip() for l in open(self.rvas_path) if l.strip() and not l.startswith("#")]

    def add_function(self, reverseme_bin, class_name, function_name, env=None):
        """Add `function_name` to `class_name` (which must already exist): record it, refresh the shared
        decomp/ tree over the union of every function ever added (any class), then seed its body into the
        class's src.c (once; a function already in this class, or a function already in ANOTHER class, is
        refused -- `find_class_of` first)."""
        c = self.get_class(class_name)
        if not c.exists():
            raise ProjectError("no class %r -- run `class add %s` first" % (class_name, class_name))
        owner = self.find_class_of(function_name)
        if owner == class_name:
            return "already in this class"
        if owner is not None:
            raise ProjectError("%r is already in class %r" % (function_name, owner))

        meta = self.load()
        module, module_path = meta["module"], meta["module_path"]
        rva = self._resolve_rva(reverseme_bin, module, module_path, function_name, env)

        rvas = self.all_rvas()
        rva_hex = "0x%X" % rva
        if rva_hex not in rvas:
            rvas.append(rva_hex)
            with open(self.rvas_path, "w") as f:
                f.write("\n".join(rvas) + "\n")

        self._refresh_decomp(reverseme_bin, module, module_path, env)
        body = self._extract_function(function_name)
        if body is None:
            raise ProjectError("%r was decompiled but its body wasn't found in decomp/src -- "
                                "see decomp/status.jsonl for its status" % function_name)
        with open(c.src_path, "a") as f:
            f.write(body.rstrip() + "\n")
        cmeta = c.load()
        cmeta["functions"].append(function_name)
        c.save(cmeta)
        return "added"

    def _funcs_all(self, reverseme_bin, module, module_path, env):
        """`reverseme funcs <module> --all`, re-run fresh each time (a few hundred ms): simpler and never
        stale, and `add_function` is an interactive, occasional operation, not a hot loop."""
        cache = os.path.join(self.dir, "funcs_all.txt")
        r = subprocess.run([reverseme_bin, "funcs", module, "--all", "--dll", module_path],
                            env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise ProjectError("funcs --all failed: %s" % (r.stdout + r.stderr)[-1000:])
        with open(cache, "w") as f:
            f.write(r.stdout)
        base = PE(open(module_path, "rb").read()).base
        return read_funcs(cache, base)

    def _resolve_rva(self, reverseme_bin, module, module_path, function_name, env):
        funcs = self._funcs_all(reverseme_bin, module, module_path, env)
        for rva, size, name in funcs:
            if name == function_name:
                return rva
        raise ProjectError("%r is not a function name `reverseme funcs --all` knows for %s "
                            "(a name from `names`/annotations, not sub_<addr> unless that's really its name)"
                            % (function_name, module))

    def _refresh_decomp(self, reverseme_bin, module, module_path, env):
        os.makedirs(self.decomp_dir, exist_ok=True)
        r = subprocess.run([reverseme_bin, "decompile-all", module, "--out", self.decomp_dir,
                            "--list", self.rvas_path, "--jobs", "4"], env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise ProjectError("decompile-all failed: %s" % (r.stdout + r.stderr)[-2000:])
        r = subprocess.run([reverseme_bin, "emit", module, "--out", self.decomp_dir], env=env,
                            capture_output=True, text=True)
        if r.returncode != 0:
            raise ProjectError("emit failed: %s" % (r.stdout + r.stderr)[-2000:])

    def _extract_function(self, function_name):
        """Pull one function's `/* 0x... */\\n<signature>\\n{...}` block out of whichever decomp/src/*.c
        `emit` put it in, by brace-matching from the signature line (the one right after the address
        comment) that names this function."""
        src_dir = os.path.join(self.decomp_dir, "src")
        if not os.path.isdir(src_dir):
            return None
        sig_re = re.compile(r"\b%s\s*\(" % re.escape(function_name))
        for fn in sorted(os.listdir(src_dir)):
            if not fn.endswith(".c"):
                continue
            path = os.path.join(src_dir, fn)
            lines = open(path).readlines()
            for i, line in enumerate(lines):
                if line.strip().startswith("/* 0x") and i + 1 < len(lines) and sig_re.search(lines[i + 1]):
                    start = i
                    depth, j, opened = 0, i + 1, False
                    while j < len(lines):
                        depth += lines[j].count("{") - lines[j].count("}")
                        opened = opened or "{" in lines[j]
                        if opened and depth == 0:
                            return "".join(lines[start:j + 1])
                        j += 1
        return None

    def status(self, reverseme_bin, env=None):
        """[(class_name, function_name)] in project order -- callers that need rva/classify/build status
        resolve it themselves (project.py only tracks WHICH function is in WHICH class, nothing dynamic)."""
        out = []
        for name in self.class_names():
            for fn in self.get_class(name).functions():
                out.append((name, fn))
        return out
