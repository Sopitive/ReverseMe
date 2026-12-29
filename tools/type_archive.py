#!/usr/bin/env python3
"""Share ReverseMe user types between builds. Push and pull preview unless --apply is given."""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile


def unpack(doc):
    if doc.get("format") != "reverseme-usertypes-1":
        raise ValueError("unsupported user type format")
    items = {}
    for group, entries in doc.items():
        if group in ("source", "format"):
            continue
        if group in ("structs", "aliases", "typedefs", "enums"):
            for item in entries:
                key = group, item["name"]
                if key in items:
                    raise ValueError(f"duplicate {key}")
                items[key] = item
        elif entries:
            items[group, ""] = entries
    return items


def pack(items):
    doc = dict(format="reverseme-usertypes-1", source="ReverseMe type archive",
               structs=[], aliases=[], typedefs=[], enums=[], asserts=[], vmethods=[])
    for (group, name), item in items.items():
        if name:
            doc[group].append(item)
        else:
            doc[group] = item
    return doc


def merge(base, local, remote):
    result = local.copy()
    conflicts = []
    for key in dict.fromkeys([*base, *local, *remote]):
        old, ours, theirs = (data.get(key) for data in (base, local, remote))
        if theirs == old or ours == theirs:
            continue
        if ours != old:
            conflicts.append(" ".join(key))
        elif theirs is None:
            result.pop(key, None)
        else:
            result[key] = theirs
    if conflicts:
        raise ValueError("conflicting edits: " + ", ".join(conflicts))
    return result


def render(items):
    return json.dumps(pack(items), indent=2, sort_keys=True) + "\n"


def file_digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sync(args, db):
    db.execute("BEGIN IMMEDIATE" if args.apply else "BEGIN")
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if tables and tables != {"attachments", "revisions"}:
        raise ValueError("not a ReverseMe type archive")
    db.execute("CREATE TABLE IF NOT EXISTS revisions(id INTEGER PRIMARY KEY, stamp DEFAULT CURRENT_TIMESTAMP, doc TEXT)")
    if args.action == "log":
        for row in db.execute("SELECT id,stamp FROM revisions ORDER BY id DESC"):
            print(*row)
        return
    if not args.module:
        raise ValueError("supply a module path")
    module = args.module.resolve(strict=True)
    sha = file_digest(module)
    root = Path(os.getenv("REVERSEME_ANNOT_DIR") or
                Path(os.getenv("REVERSEME_ROOT") or ".") / ".reverseme/annotations").resolve()
    env = dict(os.environ, REVERSEME_ANNOT_DIR=str(root))
    cmd = [args.rm, "types", module.name, "--dll", str(module)]

    def read_local():
        return unpack(json.loads(subprocess.check_output(cmd + ["user-header", "--json"], env=env)))

    db.execute("CREATE TABLE IF NOT EXISTS attachments(project TEXT PRIMARY KEY, rev INTEGER)")
    project = hashlib.sha256((str(root) + sha).encode()).hexdigest()
    previous = db.execute("SELECT rev FROM attachments WHERE project=?", (project,)).fetchone()
    rev = previous[0] if previous else 0
    latest = db.execute("SELECT coalesce(max(id),0) FROM revisions").fetchone()[0]

    def snapshot(n):
        if not n:
            return {}
        return unpack(json.loads(db.execute("SELECT doc FROM revisions WHERE id=?", (n,)).fetchone()[0]))

    local, remote = read_local(), snapshot(latest)
    print(f"Attached revision {rev}, archive revision {latest}")
    if args.action == "push":
        if rev != latest and local != remote:
            raise ValueError("pull the latest revision before pushing")
        before, after = remote, local
    else:
        if not latest:
            raise ValueError("empty archive, push a build first")
        before, after = local, merge(snapshot(rev), local, remote)
    print("".join(difflib.unified_diff(render(before).splitlines(True), render(after).splitlines(True),
                                       "current", "proposed")), end="")
    if not args.apply:
        print("Preview only. Use --apply to save.")
        return
    if file_digest(module) != sha:
        raise ValueError("module changed during synchronization")
    if args.action == "push":
        if before != after:
            latest = db.execute("INSERT INTO revisions(doc) VALUES(?)", (render(after),)).lastrowid
    elif before != after:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "types.json"
            path.write_text(render(after))
            imp = cmd + ["import", str(path)]
            subprocess.run(imp + ["--dry-run"], check=True, env=env)
            if read_local() != local:
                raise ValueError("local types changed during preview")
            backups = root / "archive-backups"
            backups.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=backups, prefix=sha[:16], suffix=".json", delete=False) as f:
                f.write(render(local).encode())
                print("Previous types saved in", f.name)
            subprocess.run(imp, check=True, env=env)
    db.execute("INSERT OR REPLACE INTO attachments VALUES(?,?)", (project, latest))
    print("Attached to revision", latest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["push", "pull", "log"])
    parser.add_argument("archive", type=Path)
    parser.add_argument("module", type=Path, nargs="?")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--rm", default=str(Path(__file__).resolve().parents[1] / "build/reverseme"))
    args = parser.parse_args()
    try:
        if not args.archive.exists() and args.action != "push":
            raise ValueError("archive does not exist")
        # Preview should never initialize an archive on disk or write to an existing one.
        if not args.apply and not args.archive.exists():
            target = ":memory:"
        elif args.apply and args.action != "log":
            target = args.archive.resolve().as_uri()
        else:
            target = args.archive.resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(target, uri=True) as db:
            sync(args, db)
    except (OSError, ValueError, sqlite3.Error, subprocess.CalledProcessError) as error:
        parser.error(str(error))
