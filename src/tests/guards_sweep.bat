@echo off
REM State-space sweep for the `guards` verb.
REM Runs guards over a spread of functions and greps for the failure modes that matter:
REM   - crashes / non-zero-but-unexpected exits
REM   - JSON that does not parse
REM   - a predicate printed with NEITHER a known expression NOR a reason (silent invention)
setlocal
set "RM=C:\Users\%USERNAME%\source\repos\ReverseMe\ReverseMe\x64\Release\ReverseMe.exe"
set "DLL=E:\SteamLibrary\steamapps\common\Halo Campaign Evolved\Meteorite\Binaries\Win64\HaloSimulation_tag_release.dll"
if exist _sweep.txt del _sweep.txt
for %%A in (0x4C13E0 0x55C720 0x300CD0 0x51BF00 0x51EA50 0x20B709 0x2AD8F8 0x2F210B 0x3FEF98 0x4096D9 0x41F7D0 0x422EE6 0x516275 0x5766D5 0x5EE182 0x2C2350 0x2B1BB4 0x4BE740 0x4BB8C0 0x780C4C) do (
  echo === %%A >> _sweep.txt
  "%RM%" guards HaloSimulation_tag_release.dll %%A --dll "%DLL%" --max 4 >> _sweep.txt 2>&1
  echo --- exit %ERRORLEVEL% >> _sweep.txt
)
echo SWEEP DONE >> _sweep.txt
