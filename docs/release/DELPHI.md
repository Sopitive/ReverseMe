# Delphi and Free Pascal programs (`delphi`)

Programs made with Delphi, or with Free Pascal / Lazarus, carry a record for each class: its name, parent, size, and tables of what
is published. Their forms are stored as resources that name the handler of every event. `delphi` reads both.

```
reverseme delphi <file|module>                     # compiler generation, counts
reverseme delphi <file|module> --classes           # parent, size, fields, methods, properties, virtual methods, interfaces
reverseme delphi <file|module> --events            # Button1.OnClick = Button1Click -> 0xADDRESS
reverseme delphi <file|module> --forms             # every form as text, as in the .dfm or .lfm file
reverseme delphi <file|module> --units | --interfaces | --funcs
reverseme delphi <file|module> --apply             # names, prototypes and layouts for `func` and the rest
```

## What works for which program

| | lists | `--apply` names | `func` with fields and parameters |
|---|---|---|---|
| Windows 64-bit (Delphi XE2 and later, Free Pascal) | yes | yes | yes |
| Windows 32-bit (Delphi 2 and later, Free Pascal) | yes | yes | no: the decompiler does not read 32-bit x86 |
| Linux ELF with fixed addresses (Free Pascal) | yes | no | no |
| Linux ELF, position independent | refused | | |

What is in the program depends on the compiler. Every version keeps published members, which covers the components and event handlers
of a form. Delphi 2010 and later also keep private fields and the parameters of public methods, unless that was turned off.

## How the version is found

Where a record keeps its parent or its tables changed with Delphi 3, 4, 2009, 2010 and the 64-bit compilers. Each known layout is
tried on the whole file. A record counts when everything in it agrees: it points at itself, its type information has the same name
and points back, the standard methods are code, and its parents end in `TObject`. If more than one record in ten, or one table
in ten, does not fit, nothing is listed.

## Proven and made up

Names from the program are printed as they are. Names made from something else are marked in `--funcs` (`made_up` in JSON): `get_Caption`
is the accessor of the property `Caption`, `on_WM_PAINT` handles that message, `virtual_1B0` is a virtual method known only by its place.
An event whose handler is not found prints `-> ?`.
