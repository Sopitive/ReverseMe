// HelpRecipesInstr.cpp -- task recipes for scripted instrumentation (`reverseme howto trace-calls` ...).
// game.exe / object_create are placeholders for your own program and function names.
#include "help/HelpData.h"

namespace rmhelp {

void AddRecipesInstr(std::vector<Recipe>& v) {
    v.push_back({"trace-calls", "Log every call to a function, with decoded arguments",
        "trace log calls arguments live frida-trace hook instrument print",
R"RM(Goal: see what a running program passes to a function (and what it returns), without writing code.

1. Name the function once so the trace is readable (skip if it has a name already):
     reverseme label game.exe 0x1A2B30 object_create
2. Trace it. Names, globs, /regex/ and module!pattern all work:
     reverseme trace game.exe object_create
     reverseme trace game.exe 'unit_*' 'weapon_*' --max-hits 200
   Every call prints its arguments and, indented by call depth, its return value:
     12.345 ms  [4242] object_create(7, 0x1f4a0000, 1)
     12.402 ms  [4242] object_create => 0x1f4c3000
3. Make the arguments readable by telling the tool their types (it reads the static prototype):
     reverseme types game.exe import my_structs.h
     reverseme types game.exe set-arg object_create a2 "struct s_object_data *"
   A struct pointer then prints its fields; a `char *` prints the string.
4. Who is calling:  reverseme trace game.exe object_create --backtrace
   Machine-readable:  add --json (one object per event; see `help trace`).
5. Stop with Ctrl-C (or --max-hits N / --timeout S). Every breakpoint is removed and the program's
   code is left exactly as it was.

If a pattern matches nothing: `reverseme names game.exe list 'object'` shows what names exist;
a name on several addresses is refused (pass the address).
)RM"});

    v.push_back({"change-return-value", "Change a function's arguments or return value while the program runs",
        "instrument script javascript replace patch return value argument override hook live force",
R"RM(Goal: make one function return something else (or receive something else), live, without
patching the program on disk.

1. A script, change.js:
     Interceptor.attach(RM.resolve('player_can_respawn'), {
       onLeave(retval) { retval.replace(ptr(1)); }        // always "yes"
     });
     Interceptor.attach(RM.resolve('object_create'), {
       onEnter(args) { args[2] = ptr(4); }                // the third argument becomes 4
     });
   A float result is in xmm0:  onLeave() { this.context.xmm0 = 3.25; }
2. Run it against the process:
     reverseme instrument game.exe change.js
   The change is in effect while the script runs; Ctrl-C removes the hooks and the program is
   back to normal. Use --timeout S for an unattended run.
3. Look first, then change: RM.args() prints the call's arguments decoded by the static
   prototype, RM.func(addr) the decompile, so you can check the signature before overriding it.
4. A script that throws inside a hook prints the error and the program keeps running.
)RM"});

    v.push_back({"port-frida-script", "Run an existing Frida script with `instrument`",
        "frida port migrate javascript interceptor script instrument compatible",
R"RM(Goal: reuse a Frida script. `instrument` implements the common Frida API (docs/INSTRUMENT.md has the
exact table), so many scripts run unchanged.

1. Try it:  reverseme instrument game.exe their_script.js
2. What usually needs a change:
   - `Interceptor.replace` / `NativeCallback` / `Stalker` / `Memory.protect`: not supported (nothing is
     injected into the program). Hook with `Interceptor.attach` and change the return value instead.
   - `readU64()` / `readS64()` return a BigInt (write `Number(x)` or compare with `0n`).
   - `Module.getExportByName(null, name)` finds exports only; for names from the name store use
     `RM.resolve('name')`.
   - Frida's `rpc.exports`, `recv()` and the host messaging channel: not present; use `send()` / stdout.
   - `require`/`import` modules and `File`/`Socket`: not present. Put the code in one file.
3. Gains: `RM.func(addr)` (decompile), `RM.proto(addr)`, `RM.struct(ptr, 'type')`, `RM.args()`,
   `RM.setName(addr, name)`. Names from `reverseme names ...` work as targets.
)RM"});
}

} // namespace rmhelp
