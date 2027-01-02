// Help for `triage` (src/triage).
#include "HelpData.h"

namespace rmhelp {

void AddVerbsTriage(std::vector<VerbDoc>& v) {
    v.push_back({"triage", "peinfo", "navigate",
        "first look at a PE file: hashes, imphash, signature, packer/compiler, entropy, overlay, embedded files, anomalies",
        "reverseme triage <module|file> [--json] [--cols N] [--window N]\n"
        "reverseme triage <module|file> entropy [--window N] [--json]\n",
        "<module|file>  a module name ReverseMe knows, or a path to any PE file (it is not recorded)\n"
        "entropy        the entropy of every --window bytes of the file, with the section each one is in\n",
        "--json         one object (fields under Output)\n"
        "--cols N       width of the entropy profile line (default 64, 0 = none)\n"
        "--window N     window for the high-entropy regions and `entropy` (default 4096 bytes, minimum 256)\n",
        "Replaces the first pass analysts make with pestudio, PE-bear, Detect It Easy, sigcheck and binwalk.\n"
        "It reads only the file and runs nothing.\n"
        "  hashes       MD5, SHA-1 and SHA-256 of the file. imphash is computed with pefile's rules, so it\n"
        "               matches VirusTotal: DLL names lower-cased without .dll/.ocx/.sys, and ws2_32, wsock32\n"
        "               and oleaut32 ordinals named. Delay imports are not included. The Rich hash is the MD5\n"
        "               of the decoded Rich header, as pefile computes it. Per-section MD5s are in --json.\n"
        "  build        link time (or 'reproducible build' when a REPRO debug entry makes the timestamp a\n"
        "               hash), linker version, PDB path and symbol-server id, exports, mitigations (ASLR,\n"
        "               high-entropy ASLR, DEP, CFG, no SEH), and the header checksum against the computed one.\n"
        "  signature    Authenticode: signer and issuer, validity, signing time (countersignature or\n"
        "               RFC 3161), program name, nested signatures. The file digest is recomputed and compared\n"
        "               with the signed one. The certificate chain and the signature itself are NOT\n"
        "               verified, so 'digest matches' means unchanged since signing, not trusted.\n"
        "  identified   packers and protectors (UPX, VMProtect, Themida, ASPack, MPRESS, Enigma, PECompact, ...),\n"
        "               compilers (MSVC version from the Rich header, MinGW, Go, Rust, Delphi, .NET) and\n"
        "               installers (NSIS, Inno Setup, WiX Burn, InstallShield, SFX archives). Each line names its\n"
        "               evidence in [brackets]. 'probably packed' needs high entropy plus a W+X section or a\n"
        "               small LoadLibrary/GetProcAddress import table.\n"
        "  entropy      Shannon entropy in bits per byte, overall, per section and as a profile across the file.\n"
        "               Runs of windows at >= 7.2 are listed as high-entropy regions: compressed or encrypted\n"
        "               data, or embedded keys.\n"
        "  overlay      data past the last section, not counting a certificate table at the end.\n"
        "  embedded     PE, ELF, 7-Zip, RAR and CAB headers anywhere after the first byte; ZIP and gzip only in\n"
        "               the overlay, where false positives are rare.\n"
        "  imports      count, plus APIs grouped by behaviour (injection, anti-debugging, dynamic resolution,\n"
        "               network, crypto, persistence, input capture, ...). Having an import is not proof of\n"
        "               use.\n"
        "  anomalies    wrong checksum, entry point outside code or in the last section, odd timestamps, TLS\n"
        "               callbacks, no imports, a signature that no longer matches, data after the certificate\n"
        "               table, overlapping sections, SizeOfImage too small, no ASLR, no DEP.\n",
        "Text: one labelled line per fact, then tables for sections, high-entropy regions, embedded files and\n"
        "imports. Entropy profile: one character per slice of the file, from blank (0) to a full block (8).\n"
        "--json: {module, path, size, kind, md5, sha1, sha256, imphash, rich_hash, machine, subsystem, dll,\n"
        "dotnet, timestamp, timestamp_utc, reproducible, linker, entry_rva, checksum, checksum_ok, pdb_path,\n"
        "pdb_id, export_name, export_count, tls_callbacks, mitigations, mitigations_missing, signature:{present,\n"
        "parsed, signer, issuer, valid, signing_time, program, digest_alg, signed_digest, file_digest,\n"
        "digest_match, nested, note, certificates:[{subject, issuer, not_before, not_after, serial, sha1}]},\n"
        "identified[], entropy, entropy_profile[], sections:[{name, rva, vsize, file_offset, file_size,\n"
        "characteristics, entropy, md5, notes[]}], overlay:{offset, size, entropy, what},\n"
        "high_entropy_regions:[{from, to, entropy, where}], embedded:[{offset, what, where}], imports:{count,\n"
        "dlls, notable:{category:[api]}}, anomalies[]}\n",
        "reverseme triage haloreach.dll\n"
        "reverseme triage ~/samples/dropper.exe --json\n"
        "reverseme triage setup.exe entropy --window 1024\n",
        "sections resources imports sdk",
        "all"});
}

} // namespace rmhelp

namespace rmhelp {

void AddVerbsPatch(std::vector<VerbDoc>& v) {
    v.push_back({"patch", "", "names",
        "change bytes of a binary (bytes, assembled instructions, NOPs) and write a patched copy",
        "reverseme patch <module> <addr> bytes <hex...>\n"
        "reverseme patch <module> <addr> asm \"<instruction>[; <instruction>]\"\n"
        "reverseme patch <module> <addr> nop [N]\n"
        "reverseme patch <module> <addr> undo\n"
        "reverseme patch <module> undo --all\n"
        "reverseme patch <module> apply --out FILE [--strip-signature] [--no-checksum] [--force]\n",
        "<addr>   a VA (0x...), module+rva, or a name\n"
        "bytes    the new bytes, as hex: 90 90, EB05, 0x74,0x05\n"
        "asm      Intel syntax, ';' between instructions; jumps and calls take absolute targets. The patch\n"
        "         is padded with NOPs to the end of the last instruction it overwrites, so no half\n"
        "         instruction is left behind\n"
        "nop      replace N whole instructions (default 1) with NOPs\n"
        "undo     remove the patch that covers <addr>; `undo --all` removes every patch of the module\n"
        "apply    write the patched file to --out; the analysed file is never modified\n",
        "--out FILE         where apply writes the patched copy (refused if it is the analysed file)\n"
        "--strip-signature  remove the Authenticode signature, which no longer matches after a patch\n"
        "--no-checksum      leave the PE header checksum as it was (default: recompute it)\n"
        "--force            overwrite an existing --out\n"
        "--by WHO           who made the patch (default user)\n"
        "--json             machine-readable result\n",
        "Patches are recorded in the store, keyed by the original file's SHA-256, together with the bytes\n"
        "they replace. `apply` checks that the file still has those bytes, writes every patch into a copy,\n"
        "recomputes the PE checksum and reports what happened to the signature. Patches never overlap: undo\n"
        "the old one first. A patch must lie in bytes the file has (not uninitialised data).\n"
        "Analysis verbs (func, xref, ...) keep reading the original file; open the patched copy to analyse\n"
        "the patched program.\n",
        "patch: the address, the size, then `was` and `now` lines with bytes and their disassembly.\n"
        "patches: the same for every patch, with who made it and when. apply: the output file, the count,\n"
        "the checksum change and a note about the signature.\n",
        "reverseme patch game.exe 0x14001A2B3 asm \"jmp 0x14001A2F0\"\n"
        "reverseme patch app.exe ShowSplash nop 2\n"
        "reverseme patch game.exe 0x140301000 bytes 01 00 00 00\n"
        "reverseme patches game.exe\n"
        "reverseme patch game.exe apply --out game.patched.exe --strip-signature\n",
        "patches comment triage",
        "all"});
    v.push_back({"patches", "", "names",
        "list the patches you recorded, or find where a file or a running program was patched by someone else",
        "reverseme patches <module> [--json]\n"
        "reverseme patches <module> --find [--all] [--jobs N] [--json]\n"
        "reverseme patches <patched file> --against <original file> [--json]\n"
        "reverseme patches <module> --live <program.exe | pid> [--json]\n",
        "<module>  the binary, or the path of a file (--find, --against); with --live, the program or one of\n"
        "          the DLLs it has loaded\n",
        "--find           one file, no original: places that look patched, each with a confidence and the reason\n"
        "--against FILE   compare with the original file: every change, by function, with what it does\n"
        "--live PROC      compare the code in the memory of a running process with its file on disk\n"
        "--all            --find: weak signs (confidence low) too\n"
        "--jobs N         --find: threads to use (default: up to 8)\n"
        "--dll PATH       the file, when <module> is only a name\n"
        "--json           without the three options: {module, patches:[{rva, va, old, new, size, kind, text,\n"
        "                 old_asm, new_asm, by, ts}]}. With one of them the same fields for every place, and\n"
        "                 confidence (exact, high, medium, low), section, function {rva, name, offset} or\n"
        "                 null, target {va, text, returns_to}, reached_from, evidence; beside the list:\n"
        "                 mode, file, compared_with, pid, base, file_changes, harmless, weak_not_shown, notes\n",
        "Without an option: the patches recorded with `patch`.\n"
        "\n"
        "--find follows every function of the file and reports what a compiler does not write: a jump over\n"
        "a function's start or middle, calls and jumps into added sections or free space, runs of nops,\n"
        "early returns, code behind the end of the code section, added sections and imports, a moved entry\n"
        "point. These are signs, not proof. What often looks like a patch and is none (compiler tail jumps,\n"
        "incremental-link tables, hot-patch space, padding for control flow guard) is only counted. A\n"
        "changed number or condition cannot be seen without the original.\n"
        "\n"
        "--against is exact. Two different builds are refused: use `builddiff` for those.\n"
        "\n"
        "--live only reads memory; the process is not stopped and nothing is attached to it. Relocations\n"
        "and import addresses are set by the loader and not listed, except an import that leads to a place\n"
        "no loaded module exports. On Linux the process must be one you may read (ptrace_scope).\n"
        "\n"
        "Only 64-bit x86 Windows files.\n",
        "By function: address, size, what the patch does; then `was` and `now` with bytes and instructions,\n"
        "`why` with the signs (--find), `from` with the places that lead to added code. Then changes of the\n"
        "file itself, what was counted as harmless, and notes about limits.\n"
        "kinds: redirect, call-redirect, skip, return, branch, constant, address, code, added-code,\n"
        "breakpoint, pointer, data, import.\n",
        "reverseme patches game.exe\n"
        "reverseme patches mod.dll --find\n"
        "reverseme patches game.patched.exe --against game.exe\n"
        "reverseme patches game.exe --live game.exe --json\n",
        "patch builddiff triage",
        "all"});
}

} // namespace rmhelp

namespace rmhelp {

void AddVerbsCrypto(std::vector<VerbDoc>& v) {
    v.push_back({"crypto", "findcrypt", "names",
        "find cryptographic and hashing constants (AES, DES, MD5, SHA, CRC, ChaCha, RSA, ...) and the functions that use them",
        "reverseme crypto <module> [--json] [--tag] [--all]\n",
        "<module>  the binary\n",
        "--tag     tag every function that holds or references a constant: `crypto` and `crypto:<algorithm>`\n"
        "          (e.g. crypto:aes, crypto:sha-256), with the constant and its address as evidence\n"
        "--all     also show weak matches: single common constants (CRC-32 polynomial, Curve25519 121665, the\n"
        "          AES Rcon bytes, PEM headers) with no stronger match for the same algorithm\n"
        "--json    {module, findings:[{algorithm, what, weak, in_code, big_endian, file_offset, rva, va, section,\n"
        "          bytes, functions:[{rva, name}], references}], functions_tagged}\n",
        "Like IDA's findcrypt and signsrch. About 60 signatures, each tried in both byte orders:\n"
        "  tables         AES S-boxes and T-tables, DES S-box / SP-box / IP, CRC-16/32/32C/64, Blowfish, Twofish q0,\n"
        "                 SM4, GOST, SHA-256/512 K, SHA-3 round constants, zlib length bases\n"
        "  initial values MD5/SHA-1, SHA-224/256/384/512 (= BLAKE2), SipHash, Poly1305 clamp, FNV-64, xxHash64\n"
        "  strings        ChaCha/Salsa \"expand 32-byte k\", Base64 and Base64url alphabets, PEM headers, zlib version\n"
        "  DER            RSA PKCS#1 DigestInfo prefixes (SHA-1, SHA-256), the rsaEncryption OID, P-256 and\n"
        "                 secp256k1 parameters\n"
        "  code           constants compiled into instructions (unrolled MD5, SHA-1 / RIPEMD round constants,\n"
        "                 ChaCha, FNV-1a, MurmurHash3, xxHash32, TEA, RC5): they count only when enough of the\n"
        "                 set sits within 4 KB of code\n"
        "A table in data is followed back to the functions whose RIP-relative operands point into it (or up to\n"
        "256 bytes before its end). Functions are the .pdata ranges; a table reached only through a pointer\n"
        "shows `no code reference found`. A match is evidence that the algorithm is present, not proof: MD5 and\n"
        "SHA-1 share initial values, SHA-512 and BLAKE2b share theirs, and some tables appear in unrelated code.\n",
        "One line per finding: algorithm, what matched, address, section, then the functions that hold or use\n"
        "it. Then the list of functions with every algorithm each one touches.\n",
        "reverseme crypto sample.exe\n"
        "reverseme crypto sample.exe --tag && reverseme find sample.exe --tag crypto\n"
        "reverseme crypto sample.exe --json --all\n",
        "triage sdk find tag",
        "all"});
}

} // namespace rmhelp

namespace rmhelp {

void AddVerbsYara(std::vector<VerbDoc>& v) {
    v.push_back({"yara", "", "names",
        "scan files with YARA rules, check rule files, and generate rules from functions or strings",
        "reverseme yara scan <module|file|dir> <rules.yar|rules dir|compiled rules>... [--recursive] [--json] [--timeout S]\n"
        "reverseme yara gen <module|file> <fn|addr>... [--name N] [--loose] [--max-bytes N] [--out F] [--goodware DIR]\n"
        "reverseme yara gen <module|file> --strings [--name N] [--count N] [--out F] [--goodware DIR]\n"
        "reverseme yara check <rules.yar|dir>...\n",
        "scan   match the rules against a module, a file or every file of a directory. Rules come from .yar /\n"
        "       .yara files, directories of them (each file is its own namespace) or one file compiled by yarac.\n"
        "       In a PE file every string match is placed at its VA, section and function\n"
        "gen    write a rule. With functions: their bytes as hex strings in which everything that changes between\n"
        "       builds or load addresses is a wildcard (RIP-relative displacements, call / jump targets, absolute\n"
        "       and image-base-relative addresses; --loose also struct offsets and large immediates). With\n"
        "       --strings: the file's most distinctive strings (URLs, paths, registry keys, messages; not import\n"
        "       names, runtime or C++ library text) and its imphash. The rule is compiled and must match its own\n"
        "       sample; the result is printed to stderr\n"
        "check  compile rule files and report errors and warnings\n",
        "--recursive      scan: descend into subdirectories\n"
        "--json           scan: {target, rule_files, scanned, matched, files:[{file, matches:[{namespace, rule,\n"
        "                 tags[], meta{}, strings:[{id, offset, length, va, section, function, data}]}]}]}\n"
        "--timeout S      scan: seconds per file (default 120)\n"
        "--name N         gen: the rule name (default <file>_code / <file>_strings)\n"
        "--loose          gen: also wildcard struct offsets and immediates above 0xFFFF (matches more builds)\n"
        "--max-bytes N    gen: bytes taken from each function (default 1024)\n"
        "--count N        gen --strings: strings in the rule (default 20; the condition needs 60% of them)\n"
        "--goodware DIR   gen: files the rule must NOT match (e.g. a clean Windows / SDK folder). Strings found\n"
        "                 in them are dropped, and the finished rule's false positives on them are reported\n"
        "--out F          gen: write the rule to F instead of stdout\n",
        "Uses libyara 4.5.8, built in, so it needs no YARA installation and gives the same results as the yara\n"
        "command line. Modules: pe, elf, math, time, console, string, hash, dotnet, macho, dex. pe.imphash()\n"
        "and the hash module work. pe.signatures is not available (it needs OpenSSL): `triage` reads\n"
        "Authenticode signatures. Scanning running processes is not supported.\n",
        "scan: per matching file, each rule (namespace:rule [tags]), its description, and each string match:\n"
        "identifier, file offset, VA and section, function, and the matched data. gen: the rule on stdout (or\n"
        "--out), then `// verified: ...` and the goodware result on stderr. Exit code 1 when the rule does not\n"
        "match its own sample.\n",
        "reverseme yara scan sample.exe ~/rules/\n"
        "reverseme yara scan ~/samples rules.yar --recursive --json\n"
        "reverseme yara gen sample.exe DecryptConfig --name Family_DecryptConfig --out family.yar\n"
        "reverseme yara gen sample.exe --strings --goodware 'C:\\Windows\\System32'\n"
        "reverseme yara check ~/rules/\n",
        "triage crypto bytesearch",
        "all"});
}

} // namespace rmhelp
