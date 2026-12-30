# ReverseMe — scripted instrumentation (`instrument`, `trace`)

`reverseme instrument` runs a JavaScript file against a running process; `reverseme trace`
logs calls to named functions. The API follows [Frida](https://frida.re)'s, so scripts and habits
carry over, and adds a `RM` namespace that brings in what ReverseMe knows statically: the name
store, the decompiler, prototypes and your imported struct types.

It is an ordinary, visible debugger feature: the same ptrace breakpoints as `bp` and `hook`
(Linux; Wine/Proton processes). Nothing is injected, hidden or disguised.

* The script runs **in the reverseme process** (QuickJS), not inside the target.
* A hook stops the target's thread, hands your callback its registers, and resumes it when the
  callback returns. A hit costs about 30–200 µs plus whatever the script does.
* On exit, on a script error, on Ctrl-C and on `kill`, every breakpoint is removed and the code
  bytes put back. If reverseme itself is killed hard, the next `attach`/`instrument` restores the
  bytes from the patch journal (best effort).
* Only attach to a process you started and own. Anti-cheat software is not something to attach
  to; this is a debugging tool.

## Quick start

```
reverseme instrument game.exe hooks.js          # by module name (the one process mapping it)
reverseme instrument 4242 hooks.js --timeout 60 # by pid
reverseme instrument 4242 --eval 'console.log(Process.enumerateModules().length)'
reverseme trace game.exe 'unit_*' --max-hits 100
```

`hooks.js`:

```js
const create = RM.resolve('object_create');              // a name from the name store or an export
Interceptor.attach(create, {
  onEnter(args) {
    this.type = args[0].toInt32();
    console.log('object_create(' + RM.args().join(', ') + ')');   // decoded by the static prototype
  },
  onLeave(retval) {
    console.log('  type', this.type, '->', retval);
    if (retval.toInt32() === -1) retval.replace(ptr(0));         // change the return value
  }
});
```

## What is supported

| Frida API | Notes |
|---|---|
| `Interceptor.attach(target, {onEnter, onLeave})` or `attach(target, fn)` | `target`: NativePointer, number, BigInt or `"0x…"`. Several listeners per address work. `this.context`, `this.threadId` (Windows thread id), `this.returnAddress`, `this.depth`; properties you set on `this` live from `onEnter` to `onLeave`. `args[i]` reads and (assignment) writes argument *i*; `retval.replace(v)`, `retval.replaceFloat(x)`. Returns `{detach()}`. |
| `Interceptor.detachAll()` | |
| `Interceptor.replace/revert` | **not supported** (no code is injected). Hook and change the return value instead. |
| `this.context` | `rax … r15`, `rip`, `rsp`, `eflags` as NativePointers (assign to change; `rsp` and `rip` cannot be changed); `xmm0 … xmm7` as doubles (the low 64 bits); `pc`, `sp`. Valid only inside the callback. |
| `ptr()`, `NativePointer`, `NULL` | `add sub and or xor shl shr not equals compare isNull toInt32 toUInt32 toNumber toString(radix)`, `read/write` `S8 U8 S16 U16 S32 U32 S64 U64 Float Double Pointer Utf8String Utf16String CString ByteArray`. **`readU64/readS64` return BigInt**; a pointer's value is `ptr.v` (BigInt). |
| `Memory` | `read*`/`write*`, `scanSync(addr, size, pattern)`, `scan(…, {onMatch, onComplete})`, `alloc(size)`, `allocUtf8String`, `allocUtf16String`, `copy`, `dup`. Patterns are Frida's (`48 8b ?? 05`, nibble wildcards `4?`). `Memory.protect` is not supported. `alloc` calls `VirtualAlloc` in the target, so it needs a hook callback (or an idle main thread). |
| `Module` / `Process` | `Process.id/arch/platform/pointerSize/pageSize`, `enumerateModules()`, `getModuleByName`, `findModuleByName`, `findModuleByAddress`; a module has `name path base size findExportByName getExportByName enumerateExports`; `Module.findBaseAddress`, `Module.findExportByName(moduleOrNull, name)`, `getExportByName`. `Process.enumerateThreads`, `setExceptionHandler`: not supported. |
| `NativeFunction(addr, ret, [args])` | Types: `void bool char uchar int8 uint8 int16 uint16 short ushort int uint int32 uint32 long ulong int64 uint64 size_t ssize_t pointer float double`. 64-bit integers come back as BigInt. Inside a hook callback the call runs on the stopped thread; outside one it needs the main thread to be in the program's own code, otherwise it is refused with a message. `NativeCallback` is not supported. |
| `Thread.backtrace(context?, Backtracer.ACCURATE\|FUZZY)` | NativePointers, innermost first. `ACCURATE` follows rbp chains and falls back to scanning the stack for return addresses (x64 code without frame pointers needs that). |
| `DebugSymbol.fromAddress(a)` | `{address, name, moduleName, fileName:'', lineNumber:0}`; `toString()` is `module!name+0xoff`, using the name store and `.pdata`. `fromName`, `getFunctionByName`, `findFunctionsNamed`. |
| `hexdump(target, {offset, length, header})` | |
| `send(obj)`, `console.log/info/warn/error` | Plain text by default; `--json` prints `{"type":"send","payload":…}` / `{"type":"log","level":…,"payload":…}` lines. `recv()` is a no-op (there is no host channel). |
| `setTimeout/setInterval/setImmediate/clear*` | Timers run between hook hits. |
| Promises, classes, `Proxy`, BigInt, `JSON`, … | QuickJS-ng (modern ECMAScript). No `require`/modules, no `File`, `Socket`, `Process.spawn`. |
| `Stalker`, `ObjC`, `Java`, `Script.evaluate`, `rpc.exports` | not supported. |

## The `RM` namespace

| | |
|---|---|
| `RM.name(addr)` | the name at exactly `addr` (name store + exports), or `null` |
| `RM.resolve(name)` | NativePointer for a name (`name`, `module!name`, `module+0x10`, `0x…`). A name on several addresses throws and lists them. |
| `RM.symbolize(addr)` | `module!name+0xoff` |
| `RM.func(addr)` | the static decompile (dc, with your applied types) of the function containing `addr` |
| `RM.proto(addr)` | `{text, name, ret, params:[{name, type}]}` parsed from that decompile, or `null` |
| `RM.struct(ptr, 'type')` | reads a `types <module> import`-ed struct at `ptr` and returns an object with its fields (pointers as NativePointer, 64-bit values that do not fit a double as BigInt, `char[]` as strings, nested structs as objects) |
| `RM.args()` / `RM.ret()` | inside a hook: the arguments (entry) / return value (`onLeave`) formatted by the static prototype: integers, floats, strings behind `char *`, user structs behind pointers |
| `RM.setName(addr, name)` | writes the name into the annotation store (`by=instrument`); refused if the name is on another address |
| `RM.skipExit()` | inside `onEnter`: do not call `onLeave` for this call |
| `RM.exit(code)` | ends the run (exit status `code`) |

## `trace`

```
reverseme trace <exe|pid> <pattern>... [--max-hits N] [--backtrace] [--no-proto] [--force]
                                         [--max-hooks N] [--timeout S] [--json]
```

Patterns: a name (`object_create`), a glob (`unit_*`, `*_update`), a regex between slashes
(`/^hk_(alloc|free)/`), `module!pattern` for another module, or an address. Without `module!`
only the main program's names are searched. Only function starts are hooked (a data label or a
name in the middle of a function is skipped; `--force` hooks them anyway). More than
`--max-hooks` (300) functions is refused.

```
   46.357 ms  [372] it_add(97, 7)
   46.572 ms  [372] it_add => 104
   46.664 ms  [372] it_point(0x140003040 {x=3, y=4, w=1.5, tag="PT"})
```

Arguments come from the function's static prototype, so naming a function, applying types
(`types <module> set-arg …`) and importing structs makes the trace more readable, with no change
to the trace command. The decompiler cannot always tell float parameters from integer ones; set
the argument type (`types <module> set-arg fn a1 "float"`) when it matters.

## Differences from Frida worth knowing

* Addresses and 64-bit values are BigInt/NativePointer; `readU64()` returns a BigInt, not a `UInt64`.
* There is one session thread: callbacks never run concurrently. Hits from other target threads
  wait while a callback runs, so keep callbacks short.
* Wine/Proton: the target's own thread ids in `this.threadId` are Windows ids.
* `Interceptor.attach` needs the address to be code the program runs normally; hooking a
  one-byte function or the middle of an instruction is not safe and can crash the target. `trace`
  refuses non-function-starts unless `--force`; `Interceptor.attach` does not check.
* Exceptions in a callback are printed (first 10) and the target is resumed.

## Windows builds

The scripting layer is part of the Windows build, but the live backend it drives (the injected
agent DLL) has no hook-session protocol yet, so `instrument` and `trace` print "not available in
this build" there. On Linux they work against Wine/Proton processes.
