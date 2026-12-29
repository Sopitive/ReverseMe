@echo off
REM Cross-tool consistency check (the whole point of printing offsets plainly):
REM take the field offsets and global RVAs that `guards` reported for the validation
REM cases and paste them into the verbs guards TELLS the user to pivot to. If those
REM commands don't work as printed, the cross-reference advice is a lie.
setlocal
set "RM=C:\Users\%USERNAME%\source\repos\ReverseMe\ReverseMe\x64\Release\ReverseMe.exe"
set "DLL=E:\SteamLibrary\steamapps\common\Halo Campaign Evolved\Meteorite\Binaries\Win64\HaloSimulation_tag_release.dll"
if exist _pivot.txt del _pivot.txt

echo === guards said: reads FIELD [r13+0x4330] -^> "fieldwrite/fieldread offset 0x4330" >> _pivot.txt
"%RM%" fieldwrite HaloSimulation_tag_release.dll 0x4330 --dll "%DLL%" --max 5 >> _pivot.txt 2>&1
echo --- exit %ERRORLEVEL% >> _pivot.txt

echo === guards said: reads FIELD [rdi+0x10] -^> "fieldwrite/fieldread offset 0x10" (scoped) >> _pivot.txt
"%RM%" fieldwrite HaloSimulation_tag_release.dll 0x10 --in 0x55C720 --dll "%DLL%" --max 5 >> _pivot.txt 2>&1
echo --- exit %ERRORLEVEL% >> _pivot.txt

echo === guards said: reads GLOBAL rva 0xCA3420 -^> "readstatic 0xCA3420" >> _pivot.txt
"%RM%" readstatic HaloSimulation_tag_release.dll 0xCA3420 16 --dll "%DLL%" >> _pivot.txt 2>&1
echo --- exit %ERRORLEVEL% >> _pivot.txt

echo === guards said: reads GLOBAL rva 0xCA3420 -^> "dataxref 0xCA3420" >> _pivot.txt
"%RM%" dataxref HaloSimulation_tag_release.dll 0xCA3420 --dll "%DLL%" >> _pivot.txt 2>&1
echo --- exit %ERRORLEVEL% >> _pivot.txt

echo === guards said: reads GLOBAL rva 0x10C3550 (0x300CD0 early-out) -^> readstatic >> _pivot.txt
"%RM%" readstatic HaloSimulation_tag_release.dll 0x10C3550 16 --dll "%DLL%" >> _pivot.txt 2>&1
echo --- exit %ERRORLEVEL% >> _pivot.txt

echo === guards said: reads FIELD [r9+0x80] (0x51BF00 gate) -^> fieldwrite scoped >> _pivot.txt
"%RM%" fieldwrite HaloSimulation_tag_release.dll 0x80 --in 0x51BF00 --dll "%DLL%" --max 5 >> _pivot.txt 2>&1
echo --- exit %ERRORLEVEL% >> _pivot.txt

echo === guards reported the call site; reach must agree it is reachable >> _pivot.txt
"%RM%" reach HaloSimulation_tag_release.dll 0x4C13E0 --dll "%DLL%" >> _pivot.txt 2>&1
echo --- exit %ERRORLEVEL% >> _pivot.txt

echo PIVOT DONE >> _pivot.txt
