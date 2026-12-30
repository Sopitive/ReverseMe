# Classes: which function belongs to which class (`class`, `classes`)

A decompile shows one function. Most of what you want to know about it is its **class**: is it the
constructor, a virtual method in slot 3, a helper the other methods call? The class layer answers that, keeps the
answer next to your names, and lets you correct it. A binary with clean RTTI gets most of it for free; a binary
without RTTI, or with stripped names, gets what can be proven from the code, and you fill in the rest.

```
reverseme class mylib.dll c_widget --methods         every member: role, virtual slot, address, size, name, source
reverseme class mylib.dll c_widget --ctors           the constructor candidates, best first
reverseme class assign mylib.dll sub_180001A30 c_widget --role ctor --rename
reverseme func mylib.dll 0x1A30                      // class c_widget : c_object  (ctor)  vtable 0x180A4ECD8 ; 12 methods, 3 virtual
```

## 1. What is stored

Two kinds of records, in the annotation store (`<store>/<sha16>.jsonl`, next to the name records, keyed by the
build's SHA-256 like names):

| Record | Fields |
|---|---|
| class | name, kind (class / struct), direct bases, vtables (rvas, primary first), size (0 = unknown), source, confidence, note |
| member | function, class, role, virtual slot and vtable, confidence, source, evidence |

**Roles:** `ctor`, `dtor`, `deleting-dtor` (the scalar / vector deleting destructor in a vtable), `method`,
`virtual` (with its slot), `static`, `operator`, `thunk` (a this-adjusting thunk of a secondary vtable), `unknown`.

**Two layers.** Records you write (`by=user`, or an import) are *yours*; records the inference writes
(`class infer --apply`) are `by=infer`. Yours always win: inference never overwrites them, and when you assign a
function to a class, an automatic guess that put it elsewhere is hidden from that other class (`--all` shows it).
`class unassign` rejects a guess for good, so inference does not bring it back. Last write wins within a layer.
The lines carry no `rva` key, so older tools skip them; a store written by this version still loads in an older one.

## 2. Where the answers come from

| Source | Evidence | Typical confidence |
|---|---|---|
| `rtti` | an MSVC RTTI vtable holds the function in a slot (the class that introduced or overrode it owns it) | high |
| `vtable` | a class found without RTTI: slots of a vtable a constructor stores; a destructor called by a deleting destructor | low-high |
| `ctor-scan` | the function stores a class's vtable address into `[this+0]`: constructor or destructor (inlined constructors in a factory are listed too, low). A constructor that calls another constructor and then overwrites the vtable gives the base class, so classes WITHOUT RTTI get their hierarchy | high (RTTI vtable), med/low (found by use) |
| `call` | the function is called with the object a known constructor built (a stack object, a `new` result, a global), or with `this` by members of one class; a method that only touches fields of the base class's members is attributed to the base | med/low |
| `this-type` | the module-wide graph of who passes `this` to whom: a function that several members of one class pass `this` to, or that passes its `this` into several of them; with `--types`, a function whose first argument the type database typed as a pointer to an RTTI class (low inside a hierarchy: an inherited method is typed with the derived class its callers pass) | low/med |
| `name` | `Class::method` names (store, project, PDB-derived, typemap, template names like `vector<int>::push_back`); constructors and destructors by spelling | high |
| `prefix` | `Class_method` for a class that already exists | low |
| `user` / `import` | you, or an IDA / Ghidra export | high |

The scan is linear and conservative: it follows `this` through register copies and stack homes, not through every branch.
A class whose methods are only ever called from outside, with no vtable and no constructor of its own, is invisible
to the code; only its names (or you) can place it. Section 8 has measured numbers.

## 3. Reading: `class`, `classes`, `func`

```
reverseme classes <module> --members [pattern] [--user] [--source rtti|ctor-scan|name|user|import] [--json]
reverseme class <module> <Class | vtable address> [--methods] [--ctors] [--dtors] [--layout] [--tree] [--all] [--json]
```

`classes` without `--members` and `class <module> <Class>` without a flag print exactly what they always did (the RTTI view:
hierarchy, every vtable slot by slot). The new flags and `--members` add the association view:

* `--methods` (`-m`): every member, in reading order (constructors, destructors, deleting destructors, virtual slots in
  slot order, then the rest by address): `role`, `slot`, `address`, `size`, `name`, `source/confidence`, and for a virtual
  slot `override` (the base class has the slot too) or `new`. A member you assigned says `user`.
* `--ctors` / `--dtors`: the candidates, yours first, then real constructors, then inlined sites (a vtable stored into an
  object a factory built), best confidence first. Several candidates are normal: a class often has overloads.
* `--layout`: the `[this+off]` fields the members, and the members of the primary-base chain, read and write, one row per
  offset: size, reads, writes, and which functions touch it (`<Base>` marks a base-class member). It is read from the
  machine code, so names and types come from `types`; sizes are the widest access seen.
* `--tree`: ancestors above, every derived class below.
* `--all`: also show automatic guesses you overrode (marked).
* `--json`: the original JSON plus `source`, `confidence`, `user`, `counts`, `methods[]`, `ctors[]`, `dtors[]`, `tree`,
  `layout` for the sections you asked for.

The first call on a module scans it (about 1 s for a 100 000-function binary, less than a minute for the biggest) and
caches the result in `<cache>/<sha16>.clsinf`; the cache is rebuilt when the tool's inference changes
(`class infer --rebuild` forces it).

`func <module> <fn>` starts with one line when the function has a class **in the store** (yours, or stored by
`class infer --apply`), so a plain `func` stays what it was until you opt in:

```
// class c_widget : c_object  (ctor)  vtable 0x180A4ECD8 ; 12 methods, 3 virtual   [user]
```

`--class` also uses the cached inference, `--class-context` adds the class's other members (name and address) and its
derived classes, `--no-class` hides the line. `callers`, `callees` and `explain` mark a function `[class c_widget]` the same way, and
`explain --json` / `callers --json` carry a `class` key (only when there is one).

## 4. Writing: you decide

```
reverseme class define <module> <Class> [--base B]... [--no-base] [--vtable ADDR]... [--size N] [--kind class|struct] [--note T]
reverseme class assign <module> <fn>[,<fn>...] <Class> [--role ctor|dtor|deleting-dtor|method|virtual[:N]|static|operator|thunk]
                                      [--rename [--name N]] [--vtable ADDR] [--slot N] [--note T]
reverseme class unassign <module> <fn>[,<fn>...] [<Class>] [--forget]
reverseme class rename <module> <Class> <NewName> [--rename-members]
reverseme class delete <module> <Class>
```

All of them take `--dry-run` (`-n`: print, write nothing) and `--json`. They are explicit commands, so they write at
once; the proposals live in `class infer` (section 5).

* `assign` creates the class when it does not exist (`define` it first for bases, vtable and size). A function can sit in
  a plain `sub_XXXX` and keep its name: the association is separate from the name. `--rename` names it as well: a
  constructor `Class::Class`, a destructor `Class::~Class`, a virtual `Class::vf<slot>`, anything else keeps the name it has
  prefixed (`Class::old_name`), or takes `--name`. A name that already contains `::` is left alone, and a real name already in
  the store is never replaced by a guess ("an existing name always wins": the rename is only written for functions without
  a class-qualified name). Without `--role` the role the analysis found is kept (`method` when nothing is known).
* `unassign` takes the function out of the class (all its classes without the argument) and **rejects** the automatic guess, so
  `class infer` does not propose it again. `--forget` is the undo of an `assign`: it drops only your record and lets the
  automatic guess apply again.
* `rename` renames a class (your records and the guesses follow); `--rename-members` rewrites the `Old::` prefix of the
  members' names.
* `--json` of `assign` / `unassign` lists, per function, the memberships it had before (`previous`), which is what the
  GUI's undo uses.

An import or an agent writes with its own `--by`; anything that is not `by=infer` counts as yours.

## 5. Inference you can review: `class infer`

```
reverseme class infer <module> [<Class>] [--apply] [--all] [--max N] [--min-conf low|med|high] [--no-names] [--rebuild] [--types] [--evidence N] [--json]
```

Runs (or reads the cache of) the structural passes, adds the name-derived records, and prints the **proposals**: classes
and members the store does not hold yet, with status `new`, `changed`, `same` (already stored), `user` / `user-elsewhere`
(yours: never overwritten) or `rejected` (you unassigned it). Nothing is written without `--apply`; with it, the new and
changed proposals are appended as `by=infer` records, so `func` shows them and the type database seeds `this` from the
high-confidence ones. A second `--apply` writes nothing. `--json` carries `summary` (counts by status, source,
confidence) and `proposals[]`.

`--types` adds the type database's `this` typing (first use extracts type facts: minutes on a large binary, then cached); `--evidence N`
sets how many member links place a function by the this-graph (default 2). `--eval` measures the structural passes on the module itself (section 8); `--eval --holdout` keeps the names of half the
functions (by address) as seeds and scores the other half.

## 6. The rest of the tool

* **Types.** With `--types`, a function you (or an applied inference) put in a class has its `this` typed `Class *`, and the
  class's layout is the fields all its members touch: `int __fastcall sub_180001284(Plain *a1) { return a1->field_4 + a1->field_0; }`.
  Without class records nothing changes.
* **SQL.** `class_defs` (every class with source, bases, vtables, counts), `class_members` (function, class, role, slot,
  source, confidence, `user`, `shadowed`, evidence) and the view `class_methods_v` (joined to `functions`):
  `reverseme sql mylib.dll "SELECT class, func_name, role FROM class_methods_v WHERE role = 'ctor'"`.
  The database is rebuilt when the store or the inference cache changes (schema version 13).
* **MCP.** `class` (read: `list`, `show`, `methods`, `ctors`, `dtors`, `tree`, `layout`, `infer`, `eval`, `export`) and
  `class_set` (needs `--allow-write`: `define`, `assign`, `unassign`, `rename`, `delete`, `import`, `infer_apply`).
  Through `run`, the set commands of `class` count as writes (`--dry-run` does not).
* **Import / export.**

```
reverseme class export <module> [<Class>] [--auto] [--out FILE]
reverseme class import <module> <file.json> [--dry-run] [--force] [--by WHO] [--conf C] [--names] [--json]
```

  The file is `rm-classes-v1` (or an [IMPORT.md](IMPORT.md) `rm-import-v1` file with a `classes` section): the build's
  `input_sha256`, then `classes[]` with `name`, `kind`, `bases[]`, `vtables[]` (rvas or VAs), `size`, `note` and
  `methods[]` (`rva` / `start` / `address`, `role` / `kind`, `slot`, `vtable`, `confidence`, `name`). An IDA or Ghidra
  exporter only has to write that section. Import lands as yours (`--by`, default `import`), keeps what you already
  wrote (`--force` replaces it), is idempotent, refuses a file for another build (exit 5, `--force` overrides), and with
  `--names` also names functions that have no name yet.
* **GUI.** The Classes tab, the class row of every function, the Assign dialog and the proposal list: [GUI.md](GUI.md).

## 7. The store format

```
{"kind":"class","ver":1,"op":"define|delete|rename","class":"c_foo","to":"c_bar","ckind":"class","bases":["c_base"],"vt":["0x1982848"],"size":"0x40","src":"user","confidence":"high","by":"user","note":"","ts":"...","module":"..."}
{"kind":"member","ver":1,"op":"set|unset|reject","fn":"0x1A30","class":"c_foo","role":"ctor","slot":"2","vtable":"0x1982848","src":"ctor-scan","confidence":"high","by":"infer","evidence":"...","ts":"...","module":"..."}
```

`by=infer` is automatic; anything else is yours. `unset` carries `forget:"1"` for an undo. A future reader ignores a `kind`
or `op` it does not know, and the lines have no `rva` key, so `names`, `show` and every older tool skip them. The structural
inference caches its result in `<cache>/<sha16>.clsinf` (same line format); it is not part of the store.

## 8. How good is it

`class infer <module> --eval` takes the module's own `Class::method` names of RTTI classes as the truth, hides them from the
structural passes, and counts per source and confidence: how many of them it placed (covered), how many in the right class
(correct). Precision = correct / covered, recall = correct / truth.

| Module | Truth | Placed | Right | Precision | Recall |
|---|---|---|---|---|---|
| reach_tag_test.exe (hand-labelled names) | 462 | 103 | 103 | 100.0% | 22.3% |
| the same, `--holdout` (half the names seed, half scored) | 223 | 53 | 53 | 100.0% | 23.8% |
| the same, `--evidence 1` | 462 | 117 | 116 | 99.1% | 25.1% |
| the same, `--types` (the type database's `this`; 77 of the 153 are `low`) | 462 | 153 | 136 | 88.9% | 29.4% |
| haloreach.dll | 3 | 3 | 3 | 100.0% | 100.0% |
| MSVC fixture (tests/classes_target, with the CRT's classes) | 29 | 28 | 26 | 92.9% | 89.7% |

By source on reach_tag_test.exe: `rtti` 70 of 70, `call` 20 of 20, `this-type` 11 of 11, `ctor-scan` 2 of 2 (the others fall
in classes nothing structural reaches). With `--types` the `this-type` source adds 50 functions, 33 of them right: its answer is
the class the callers pass, which for an inherited method is the derived class, hence `low` there; by confidence the `high`
and `med` placements are 100% right, `low` 77.9%. The two fixture misses are the CRT's `~bad_alloc` / `~bad_array_new_length`, which store
the BASE class's vtable and are called by nobody: structurally they are indistinguishable from `~exception`. The fixture's
own classes (`Base`, `Derived`, `Multi`, `Other`) are 100%. Counts on reach_tag_test.exe: 2 383 RTTI classes, 407 more found by
their constructors, 2 565 constructors, 261 destructors, 14 640 virtual slots, 1 177 methods placed by calls, about 1 s. On
halo3.dll: 251 RTTI classes, 129 found by constructor, 375 constructors, 2 310 virtual slots, 0.3 s (the repo's store holds
no hand-labelled `Class::` names for it, so no truth number).

## 9. Limits

* No RTTI and no vtable: a class with no virtual function leaves no vtable for a constructor to store, so only its names
  or you place it. A class whose constructor is always inlined is found through the factories that build it (low).
* A destructor that stores the base class's vtable and is never called through a deleting destructor looks like a base
  constructor. A deleting destructor with the destructor body inlined (trivial or multi-base classes) has no separate dtor.
* Methods found by calls are `med` / `low`: a free function that takes a `Class *` first argument looks like a method.
  A method called only with `this` of derived classes is placed by the fields it touches (base fields: the base);
  one that touches no field cannot be told apart.
* Multiple inheritance: a secondary base is not recovered from a constructor chain without RTTI (the base at offset 0 is).
* The walk is linear, not flow-sensitive: `this` kept in a register across a call that clobbers it, or moved through a
  structure, is lost.
* The templates fixture and Unreal / Havok reflection classes (`sdk classes`) are read as names and RTTI like any other;
  there is no separate reflection source yet.
