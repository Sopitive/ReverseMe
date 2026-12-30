"""argtypes.json for a binary without a PDB, from dc's whole-program type database.

    python -I tools/truthbench/dctypes.py types.jsonl rvas.txt --out argtypes.json

types.jsonl = `reverseme types <module> dump` (records {k:t, id, name, size, f:[[off,size,kind,flags,pointee,count]]}
and {k:s, rva, ret, p:[[kind,size,pointee,delta]]}); kind bits K_INT 1, K_FLOAT 2, K_PTR 4, K_VEC 8,
K_SIGNED 16, K_CODE 32. Writes the format truth.py --argtypes writes (arena.py's input) for the functions in
rvas.txt: a pointer parameter whose pointee is an inferred struct becomes a pointer to that struct, with the
structs reachable from it. The types are dc's inference, not a ground truth: the world is the same for every engine,
but it is only as plausible as the inferred layout (a field dc never saw accessed stays zero).
"""
import argparse, json

K_INT, K_FLOAT, K_PTR, K_VEC, K_SIGNED, K_CODE = 1, 2, 4, 8, 16, 32


def field_desc(f, types):
    off, size, kind, flags, pointee, count = f
    if kind & K_PTR:
        if kind & K_CODE:
            el = {"k": "ptr", "sz": 8, "to": {"k": "func"}}
        elif pointee is not None and pointee >= 0 and pointee in types:
            el = {"k": "ptr", "sz": 8, "to": {"k": "struct", "sz": types[pointee]["size"], "sid": "%X" % pointee}}
        else:
            el = {"k": "ptr", "sz": 8, "to": {"k": "other", "sz": 0}}
    elif kind & K_FLOAT:
        el = {"k": "float", "sz": size}
    elif kind & K_VEC:
        el = {"k": "other", "sz": size}
    else:
        el = {"k": "int", "sz": size if size in (1, 2, 4, 8) else 4, "sg": bool(kind & K_SIGNED)}
    if count and count > 1:
        return {"k": "arr", "sz": size * count, "n": count, "el": dict(el, sz=size if el["k"] != "ptr" else 8)}
    return el


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("types"); ap.add_argument("rvas"); ap.add_argument("--out", required=True)
    a = ap.parse_args()
    want = {int(l.split()[0], 16) for l in open(a.rvas) if l.split() and l.split()[0].startswith("0x")}
    types, sigs = {}, {}
    for l in open(a.types):
        r = json.loads(l)
        if r["k"] == "t":
            types[r["id"]] = r
        elif r["rva"] in want:
            sigs[r["rva"]] = r
    params, need = {}, set()
    for rva, s in sigs.items():
        ds = []
        for kind, size, pointee, _ in s["p"]:
            if kind & K_PTR and pointee >= 0 and pointee in types:
                ds.append({"k": "ptr", "sz": 8, "to": {"k": "struct", "sz": types[pointee]["size"], "sid": "%X" % pointee}})
                need.add(pointee)
            else:
                ds.append({"k": "ptr" if kind & K_PTR else "float" if kind & K_FLOAT else "int", "sz": size or 8})
        params["%X" % rva] = ds
    structs, todo = {}, sorted(need)
    while todo:
        i = todo.pop()
        if "%X" % i in structs:
            continue
        t = types[i]
        fields = [{"off": f[0], "name": "f%X" % f[0], "d": field_desc(f, types)} for f in t["f"]]
        structs["%X" % i] = {"name": t["name"], "size": t["size"], "union": False, "fields": fields}
        for f in fields:
            d = f["d"]
            d = d.get("el", d)
            if d.get("k") == "ptr" and d.get("to", {}).get("k") == "struct":
                todo.append(int(d["to"]["sid"], 16))
    json.dump({"params": params, "structs": structs}, open(a.out, "w"))
    print("dctypes: %d functions, %d with a struct pointer parameter, %d structs -> %s" % (
        len(params), sum(1 for d in params.values() if any(x.get("to", {}).get("k") == "struct" for x in d)), len(structs), a.out))


if __name__ == "__main__":
    main()
