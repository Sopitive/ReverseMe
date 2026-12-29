# ETW providers and TraceLogging: manifests, events and the code that emits them

Event Tracing for Windows logging is described in the binary itself. A module either embeds a provider *manifest* (a
`WEVT_TEMPLATE` resource) or carries *TraceLogging* metadata (self-describing blobs in its data). Both name the events a
component can emit, with their fields, which makes them an oracle for what the code does: `PushNotifications ... a channel
request has completed: %1 [AppID] %2 [ChannelUri]` tells you what the function that writes event 1001 is for.

```
reverseme etw <module|file> [<provider|event>] [--json|--csv] [--brief] [--manifest|--tracelogging] [--no-sites] [--messages FILE]
reverseme etw <module|file> --names [--apply [--dry-run]]
reverseme etw scan <dir|glob>... [-r] [--providers|--events] [--match S] [--sites] [--json|--csv]
reverseme db <module> --etw        tables etw_providers, etw_events, etw_fields, etw_sites
```

The same text is `reverseme help etw`; MCP clients have the read-only `etw` tool. Nothing is written except by `--apply`, which
adds records to the annotation store.

## Manifests (`WEVT_TEMPLATE`)

The resource starts with a `CRIM` header (version, provider count, a GUID and an offset per provider). A provider (`WEVT`)
lists its element lists, each with a four-letter signature and offsets relative to the start of the resource:
`CHAN` channels, `LEVL` levels, `OPCO` opcodes, `TASK` tasks, `KEYW` keywords, `EVNT` events (48 bytes each: id, version,
channel, level, opcode, task, keyword mask, message id, and offsets of the template, opcode, level, task, keyword and
channel entries), `MAPS` value and bit maps (`VMAP` / `BMAP`), `TTBL` templates (`TEMP`: GUID, binary XML body, 20-byte
field descriptors with TDH in / out types, a map offset, count / length and a name offset) and `PRVA` (the provider name).
Strings are a 32-bit length (counting itself) followed by UTF-16. The reader bounds-checks every offset; a damaged list ends
that list and the rest is still decoded.

Message strings (`%1` insertion strings) come from the module's own `MESSAGETABLE` and from the `.mui` file next to it
(`<dir>/en-US/<name>.mui`, then other cultures). Many Windows binaries keep them only in the `.mui`; `--messages FILE` names a
different PE (the `AppXDeploymentExtensions` DLLs use the strings of `AppXDeploymentServer.dll`).

Template field rules are shown in words: `struct`, `[6]` (fixed count), `[count=NumPackages]` (count taken from an earlier
field), `len 16`, `len=Prop_Length` (byte length from an earlier field).

## TraceLogging

A TraceLogging module has a 16-byte header (`ETW0`, size, version, flags, magic `0xBB8A052B88040E86`) followed by one-byte
aligned blobs: provider blobs (type 4: GUID, size, UTF-8 name, traits such as the provider group GUID) and event blobs
(type 6: channel, level, opcode, 64-bit keyword, size, tags, name, then fields of `name\0 in-type [out-type [tags]] [count]`).
The layout is the public one in `TraceLoggingProvider.h`. Struct fields carry their member count; arrays carry a constant count.

Linking to code needs no disassembler pass over the whole module: every `lea r64, [rip+disp]` in an executable section is
checked against the blob ranges. An event blob that is loaded is an emit site (the function containing the `lea`), a
provider handle (a writable structure whose pointer field points at the provider blob, found through the base relocations)
that is loaded in a function calling `EventRegister` / `EventSetInformation` marks a registration. For manifest providers the
same trick is used with the provider GUID and with the 16-byte `EVENT_DESCRIPTOR` constants, which are matched against the
manifest's events. `calls_write` says whether the emitting function itself calls an `EventWrite*` import (many modules write
through a shared helper; those functions are annotated but never named).

## Names and annotations

`--names` lists proposals; `--apply` writes them with `by=etw` through the same store as `sigs --apply`:

* a function that emits exactly one event, calls an `EventWrite*` import itself and is at most 1 KiB becomes `Etw_<Event>`
  (manifest events: `Etw_<Provider>_<id>[v<version>]`); a thin registration function becomes `EtwRegister_<Provider>`;
* any other function of at most 8 KiB that emits exactly one distinct event (whether or not it calls `EventWrite*` itself) becomes
  `<Event>_emitter` with **low** confidence (`Etw_` stripped; manifest events: `<Provider>_<id>[v<version>]_emitter`): probably the
  event's emitter, possibly a larger routine that logs on the way, so treat it as a lead, not a fact;
* every other emitter or registrar only gets tags (`etw`, `etw-emit`, `etw-register`) and a note naming the events and fields;
* an existing name (from any source) always wins, a name proposed for two functions is dropped for both, and applying twice
  changes nothing.

## SQL

`db <module> --etw` (schema version 10) adds `etw_providers` (kind manifest | tracelogging, GUID, name, group), `etw_events`
(id / version / level / keywords / message for manifest events, name for TraceLogging), `etw_fields` (type, map, length rule)
and `etw_sites` (role emit | register, function, instruction, `calls_write`). Join `etw_sites` to `functions` on `func`.

```
SELECT p.name, e.event_id, e.message FROM etw_events e JOIN etw_providers p USING(pid) WHERE e.message LIKE '%token%';
```

## `scan`

`etw scan DIR -r` reads headers and resources of thousands of files on a thread pool (System32 and drivers: about 5,000 files
in six seconds). Without `--events` it lists providers per module; `--csv` and `--json` list every event.

## Limits

The binary XML body of a template is not interpreted (the field descriptors carry the same information). Providers whose
messages live in a different file need `--messages`. TraceLogging blob types other than 4 and 6 (the pre-2018 layouts) stop the
walk with a note. Site detection is by RIP-relative address, so an event or descriptor reached through a computed pointer is not
linked. Functions without unwind data (frameless leaf functions) are not attributed.
