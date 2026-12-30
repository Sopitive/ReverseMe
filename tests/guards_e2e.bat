@echo off
REM End-to-end integration check for the `guards` verb: every invocation path a user
REM will actually take must work, and the JSON must parse in every mode.
setlocal
set "RM=C:\Users\%USERNAME%\source\repos\ReverseMe\ReverseMe\x64\Release\ReverseMe.exe"
set "DLL=E:\SteamLibrary\steamapps\common\Halo Campaign Evolved\Meteorite\Binaries\Win64\HaloSimulation_tag_release.dll"
if exist _e2e.txt del _e2e.txt

echo [1] name resolution instead of an rva >> _e2e.txt
"%RM%" guards HaloSimulation_tag_release.dll sub_1804C13E0 --dll "%DLL%" --max 1 --no-noop >> _e2e.txt 2>&1
echo --- exit %ERRORLEVEL% >> _e2e.txt

echo [2] full VA instead of an rva >> _e2e.txt
"%RM%" guards HaloSimulation_tag_release.dll 0x1804C13E0 --dll "%DLL%" --max 1 --no-noop >> _e2e.txt 2>&1
echo --- exit %ERRORLEVEL% >> _e2e.txt

echo [3] bad target must error cleanly, not crash >> _e2e.txt
"%RM%" guards HaloSimulation_tag_release.dll NoSuchFunctionName --dll "%DLL%" >> _e2e.txt 2>&1
echo --- exit %ERRORLEVEL% >> _e2e.txt

echo [4] --from with no path must say so honestly >> _e2e.txt
"%RM%" guards HaloSimulation_tag_release.dll 0x4C13E0 --from 0x780C4C --dll "%DLL%" --no-noop >> _e2e.txt 2>&1
echo --- exit %ERRORLEVEL% >> _e2e.txt

echo [5] --depth 1 truncation must be announced >> _e2e.txt
"%RM%" guards HaloSimulation_tag_release.dll 0x4C13E0 --from 0x55C720 --depth 1 --dll "%DLL%" --no-noop >> _e2e.txt 2>&1
echo --- exit %ERRORLEVEL% >> _e2e.txt

echo [6] --no-noop and --only-noop are mutually coherent >> _e2e.txt
"%RM%" guards HaloSimulation_tag_release.dll 0x300CD0 --dll "%DLL%" --no-noop --max 1 >> _e2e.txt 2>&1
echo --- exit %ERRORLEVEL% >> _e2e.txt

echo E2E DONE >> _e2e.txt

REM JSON in every mode, written separately so each can be parsed on its own.
"%RM%" guards HaloSimulation_tag_release.dll 0x4C13E0 --dll "%DLL%" --json --max 2 > _j_sites.json 2>&1
"%RM%" guards HaloSimulation_tag_release.dll 0x4C13E0 --from 0x55C720 --dll "%DLL%" --json --max 2 > _j_from.json 2>&1
"%RM%" guards HaloSimulation_tag_release.dll 0x300CD0 --dll "%DLL%" --json --only-noop --max 3 > _j_noop.json 2>&1
"%RM%" guards HaloSimulation_tag_release.dll 0x300CC0 --dll "%DLL%" --json --only-noop > _j_stub.json 2>&1
"%RM%" guards HaloSimulation_tag_release.dll 0x2B1BB4 --dll "%DLL%" --json --only-noop > _j_mid.json 2>&1
