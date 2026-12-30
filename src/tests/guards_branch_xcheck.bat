@echo off
REM Cross-check the TARGET function's own decode (--only-noop prints the target's audit)
REM against the independent `func --raw` decoder. Branch counts must agree, because a
REM dropped branch is the exact historical failure this verb must never repeat.
setlocal
set "RM=C:\Users\%USERNAME%\source\repos\ReverseMe\ReverseMe\x64\Release\ReverseMe.exe"
set "DLL=E:\SteamLibrary\steamapps\common\Halo Campaign Evolved\Meteorite\Binaries\Win64\HaloSimulation_tag_release.dll"
if exist _xcheck.txt del _xcheck.txt
for %%A in (0x4BE740 0x4BB8C0 0x300CD0 0x51BF00 0x4C13E0 0x2C2350 0x2B1BB4 0x516275 0x780C4C 0x51EA50) do (
  echo === %%A >> _xcheck.txt
  "%RM%" guards HaloSimulation_tag_release.dll %%A --dll "%DLL%" --only-noop --max 1 >> _xcheck.txt 2>&1
  echo --- func: >> _xcheck.txt
  "%RM%" func HaloSimulation_tag_release.dll %%A --raw --full --dll "%DLL%" >> _xcheck.txt 2>&1
)
echo XCHECK DONE >> _xcheck.txt
