// HelpVerbsWaAppx.cpp -- help entry (category: winapp): appx.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsWaAppx(std::vector<VerbDoc>& v) {
    v.push_back({"appx", "", "winapp",
        "read an MSIX/APPX package, a package folder, MicrosoftGame.config or an XVC container header",
        "reverseme appx <package.msix|.appx|.msixbundle|folder|AppxManifest.xml|MicrosoftGame.config|container.xvc>\n"
        "                [--json] [--apps] [--extensions] [--activation] [--caps] [--deps] [--files] [--match S]\n"
        "reverseme appx <WindowsApps-dir|XboxGames-dir|drive-root> [--match S] [--json] [--verbose] [--volume DIR]...\n"
        "reverseme appx <package|dir|file.exe> --triage [--verbose] [--json]\n",
        "<package>   a zip package or bundle, an extracted package folder (it holds AppxManifest.xml),\n"
        "            a bare AppxManifest.xml / AppxBlockMap.xml, a GDK MicrosoftGame.config, or an\n"
        "            .msixvc/.xvc/.xvd container file\n"
        "<dir>       a directory of package folders (C:\\Program Files\\WindowsApps, XboxGames): one table row each.\n"
        "            A GDK game folder's manifest is found in <game>/Content. A drive root follows its .GamingRoot\n"
        "            (the Xbox app's game folders, usually XboxGames) and its WindowsApps folders.\n",
        "--apps, --extensions, --activation, --caps, --deps, --files   show only those sections (default:\n"
        "            everything except the file list)\n"
        "--match S   package mode: only the activation classes / servers matching S (case-insensitive\n"
        "            substring); directory mode: only the packages whose name, publisher, executables,\n"
        "            activatable classes, services or protocols match S\n"
        "--json      one JSON document instead of text\n"
        "--verbose, -v   (directory mode) also list the folders that have no readable manifest, and every\n"
        "            link and root followed; (--triage) list the plain files too\n"
        "--triage    for every .exe / .dll / .sys / .winmd of the package(s): plain (a PE whose first code\n"
        "            section reads as code), encrypted (no MZ and random-looking bytes, or valid headers over a\n"
        "            ciphertext-like code section -- the Xbox app's protected EXEs), placeholder (empty or\n"
        "            zero-filled: never downloaded), packed (VMProtect / Themida / SteamStub / UPX / Enigma /\n"
        "            Denuvo sections over high-entropy code), damaged or not-pe. Headers and a 256 KiB code\n"
        "            sample are read; nothing is decrypted or unpacked\n"
        "--volume DIR   one more mounted Windows volume to resolve broken WindowsApps links against (the NTFS\n"
        "            mounts in /proc/mounts are used already)\n",
        "Identity (name, version, architecture, publisher, the computed package family and full\n"
        "names), dependencies, capabilities, applications, and every <Extension> flattened:\n"
        "windows.activatableClass.inProcessServer / outOfProcessServer (WinRT runtime class -> the DLL\n"
        "or server that hosts it, threading model), windows.comServer (CLSID -> exe or surrogate),\n"
        "windows.protocol, fileTypeAssociation, windows.service (name, start type, account),\n"
        "backgroundTasks, appExecutionAlias and the rest as raw path=value rows. The same data feeds\n"
        "`winmd --activation` and the winapp SQL tables. The zip reader and DEFLATE are built in; the\n"
        "reader shows whether AppxBlockMap.xml, AppxSignature.p7x ('PKCX' magic) and\n"
        "[Content_Types].xml are present and counts block-map entries. It does NOT verify hashes or\n"
        "signatures. MicrosoftGame.config (GDK) prints Identity, TitleId, StoreId, MSAAppId,\n"
        "ShellVisuals and the executable list first, then every element and attribute.\n"
        "XVC/MSIXVC/XVD containers: identification only. The documented 'msft-xvd' header at 0x200\n"
        "(version, creation time, drive size, volume and user ids, type, section lengths, block size)\n"
        "or, if the layout is not recognised, the magics found in the first 64 KiB. Nothing is\n"
        "decrypted, no key is read or derived, no hash or signature is validated.\n"
        "WindowsApps entries are junctions. ntfs3 shows one that pointed to ANOTHER drive (D:\\WindowsApps\\..)\n"
        "as a broken relative link on this one; the link's tail is looked up on every mounted Windows\n"
        "volume and the hit is used (the note says which).\n"
        "Details: docs/WINAPP.md. Exit codes: 0 ok, 2 usage, 3 unreadable or malformed input.\n",
        "text: `// kind: path`, identity block, then one section per heading. Activation rows are\n"
        "  `class  kind  server-or-dll  [threading]`. Directory mode: `package version arch apps wrt com\n"
        "  caps publisher` (wrt = activatable WinRT classes, com = COM server classes).\n"
        "--json: {source,kind,name,version,...,activations[],extensions[{category,attrs[]}],info[]}.\n",
        "reverseme appx 'C:/WindowsApps/Contoso.Example_1.0.0.0_x64__abcdefghjkmnp'\n"
        "    identity, capabilities, applications, activatable classes of one installed package\n"
        "reverseme appx WindowsApps --match Xbox\n"
        "    the Xbox-related packages in a WindowsApps directory, one row each\n"
        "reverseme appx Package.msix --activation --match Auth\n"
        "    which DLL hosts each activatable class whose name contains Auth\n"
        "reverseme appx MicrosoftGame.config --json\n"
        "reverseme appx /path/to/games\n"
        "    every package on a mounted drive: its .GamingRoot game folders and WindowsApps\n"
        "reverseme appx '/path/to/games/XboxGames/Halo- The Master Chief Collection' --triage\n"
        "    which of the game's EXEs and DLLs are plain PE files and which are encrypted\n",
        "winmd com inventory reg token uwp",
        "all"});
    v.push_back({"uwp", "", "winapp",
        "the WinRT classes a game's binaries activate, checked against what a Wine prefix registers and implements",
        "reverseme uwp gaps <package-folder|XboxGames-dir|WindowsApps-dir|drive-root|file.exe>\n"
        "                   [--prefix WINEPREFIX] [--wine <wine x86_64-windows dir>] [--winmd <WinMetadata dir>]\n"
        "                   [--volume DIR]... [--all] [--json]\n",
        "<package>   anything `appx` accepts as a folder (packages are found the same way: Content/,\n"
        "            .GamingRoot, broken WindowsApps junctions), or one EXE / DLL\n",
        "--prefix P  the Wine prefix whose system.reg is read (default $WINEPREFIX, else ~/.wine). Read only;\n"
        "            Wine is not run\n"
        "--wine D    Wine's x86_64-windows DLL directory, used where the prefix holds placeholder DLLs (default:\n"
        "            a Proton prefix's own build from ../config_info, else /usr/lib/wine/x86_64-windows ...)\n"
        "--winmd D   Windows metadata (System32\\WinMetadata; default: found on a mounted Windows volume)\n"
        "--all       also list implemented classes, classes the package serves itself, classes with no\n"
        "            factory or statics, and names that are not types in Windows metadata\n"
        "--json      one JSON document\n",
        "Every EXE and DLL of the package is scanned for Windows.* / Microsoft.* identifiers (ASCII and\n"
        "UTF-16: the class-name literals RoGetActivationFactory / RoActivateInstance are called with) and for\n"
        "those two imports. Windows metadata keeps the runtime classes (enums, structs, interfaces,\n"
        "delegates and namespaces drop out) and says whether each is activatable or has statics. Wine side:\n"
        "registered = the prefix's HKLM\\Software\\Microsoft\\WindowsRuntime\\ActivatableClassId\\<class>;\n"
        "implemented = the DLL its DllPath names contains the class name (Wine's activation factories\n"
        "compare the requested name against each class they serve). A class the package's own manifest\n"
        "registers is served by the package, not by Wine.\n"
        "Ranking: missing, then registered without a factory, then the rest; within each, activatable\n"
        "classes first, then those referenced from a binary that calls the activation functions, then by\n"
        "how many binaries reference them. The default listing is the to-do list.\n"
        "Exit codes: 0 ok, 2 usage, 3 nothing to scan.\n",
        "text: a header (binaries scanned, prefix, Wine DLL directory, metadata), then\n"
        "  `# wine class metadata refs[*] wine-dll first-referenced-in` (* = referenced from a binary that\n"
        "  calls the activation functions). wine: missing | registered, no factory | registered, DLL\n"
        "  missing | implemented | package | unchecked.\n"
        "--json: {target,binaries,binaries_activating,wine_prefix,wine_builtin_dir,winmetadata,counts{},\n"
        "  classes[{rank,class,status,metadata,refs,in_activating_binary,in_windows_metadata,first_file,wine_dll}]}\n",
        "reverseme uwp gaps '/path/to/games/XboxGames/Halo- The Master Chief Collection' --prefix ~/game-prefix\n"
        "    the WinRT classes MCC's binaries use that the prefix's Wine does not provide\n"
        "reverseme uwp gaps /mnt/win/XboxGames --all --json\n",
        "appx winmd com",
        "all"});
}

} // namespace rmhelp
