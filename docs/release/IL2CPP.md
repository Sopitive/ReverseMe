# Unity games (IL2CPP)

Unity compiles a game's C# to C++ and that to `GameAssembly.dll`. No C# is left in it, but the runtime still needs every
class, method, field and text, and keeps them in a second file, `global-metadata.dat`. `il2cpp` reads both and says what
is at which address.

```
reverseme il2cpp GameAssembly.dll                               what it is: Unity version range, classes, methods
reverseme il2cpp GameAssembly.dll --types --match PlayerHealth  one class: fields with offsets, methods with addresses
reverseme il2cpp GameAssembly.dll --funcs --match Damage        functions by name
reverseme il2cpp GameAssembly.dll --strings --match http        texts, and the global each is loaded from
reverseme il2cpp GameAssembly.dll --apply                       put all of it into func, callers, sql and the GUI
```

The metadata file is found by itself in `<Game>_Data/il2cpp_data/Metadata`; give its path after the program when it is
somewhere else. `--json` works with every list. `reverseme import <module> --from il2cpp` is the same as `--apply`, with
import's options (`--only names`, `--force`, ...).

## What --apply gives you

| In the program | Shown as |
|---|---|
| a method | `Game::Player::Hit`, with its parameters' names and types |
| a generic method for given types | `System::Collections::Generic::List<int>::Add` |
| a field of an object | `this->health` |
| a static field | `Game_Player_TypeInfo->static_fields->Best` |
| a virtual method | `x->klass->ToString(x, x->klass->ToString_info)` |
| a text | a global named after it, `str_Hello_world` |
| a class or method the code refers to | `Game_Player_TypeInfo`, `Game_Player_Hit_MethodInfo` |
| the runtime's null check, bounds check and first-run setup | `il2cpp_codegen_raise_null_reference_exception()`, ... |
| the byte that says a method's setup ran (left unnamed when it may belong to an inlined method) | `Game_Player_Hit_loaded` |

Constructors are `_ctor` and `_cctor`. The compiler merges equal code, so one function can be dozens of methods: such a
function is called after what it does (`do_nothing`, `return_0`, `return_true`, `return_this`), after the name all its
methods have (`merged_get_Count`) or `merged_<address>`, and its comment says which methods it is. Reference types share generic code too: `List<object>::Add` is what
runs for a `List<string>`. Every method takes a last hidden argument, `method`.

`--types --c` writes the classes as a C header instead, for `reverseme types <module> import` or another tool.

## What is read

| | |
|---|---|
| Metadata formats | 24 to 31, 35, 38, 39 and 104 to 108: Unity 2017.1 to 6000.6 |
| Programs | Windows, 64 and 32 bit (prototypes, static fields and virtual methods: 64-bit x86 only) |
| Checked against real builds with symbols | formats 24 (2019.4) and 31 (2022.3): every function and global |
| Checked on real builds without symbols | formats 106 (6000.5) and 108 (6000.6) |
| Checked on made-up programs only | the others, and 24 from before 2019 |

No version has to be given. The tables are found by what is in them: the list of assemblies by the assemblies' names, the
type tables by the number of classes. Field offsets come from the program. For generic classes, whose offsets are worked
out only when the game runs, the runtime's rules are applied; on the four real builds those rules give the program's own
offsets for every ordinary class (all but those with a layout set by hand). Where the runtime keeps static fields and
virtual methods changes between versions, so it is measured in the game's own code; its helper functions are told by how
the code calls them.

## What is not

- **Protected games.** Some keep the metadata encrypted or change its layout. That is said and nothing is read; there is
  no attempt to undo it.
- Android (`libil2cpp.so`) and iOS builds.
- Fields kept once per thread, attributes, and what a delegate or an interface call ends up calling.

`tests/il2cpp.py` writes a small game in each layout and checks all of the above; with `REVERSEME_IL2CPP=<folder>` it also
compares real builds with their PDBs.

The record layouts follow the description in [Cpp2IL](https://github.com/SamboyCoding/Cpp2IL) (MIT).
