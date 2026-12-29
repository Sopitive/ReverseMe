# libyara 4.5.8 (vendored)

- Source: https://github.com/VirusTotal/yara/archive/refs/tags/v4.5.8.tar.gz
  (sha256 c322414975ff6f701149856613afdcd92a7e6939c284c798ae3c85618197efaa)
- Licence: BSD 3-Clause (`LICENSE` = upstream `COPYING`). `libyara/tlshc` is TLSH, upstream dual Apache-2.0 / BSD,
  distributed by YARA under its licence.
- Copied: `libyara/` only (no CLI, tests or docs).
- Built by `build.sh` (YARA_TUS / YARA_DEFS) into the `reverseme` binary for the `yara` verb (src/yarascan/YaraVerb.h).
  Objects are named `yara_<path>.o`.

## ReverseMe changes

1. `libyara/crypto.h`: a new first backend, `HAVE_RM_CRYPTO`, mapping yr_md5/sha1/sha256 to `rm_crypto.c`, so that
   `pe.imphash()`, `elf.telfhash()` and the `hash` module work without OpenSSL or WinCrypt.
2. `libyara/modules/pe/pe.c`, `libyara/modules/elf/elf.c`: `|| defined(HAVE_RM_CRYPTO)` added to the two
   "crypto available" conditions in each.
3. `rm_crypto.c` (new): MD5 and SHA-1, plus SHA-256 from src/sha256.c.

## Configuration

`-DBUCKETS_128=1 -DCHECKSUM_1B=1` (as upstream's configure), `-DUSE_NO_PROC` (no process scanning), modules: tests, pe,
elf, math, time, console, string, hash, dotnet, macho, dex. Not built: the Authenticode parser (`pe.signatures`, needs
OpenSSL), cuckoo (jansson), magic (libmagic).

To update: replace `libyara/` from a new release, re-apply the three changes above, rebuild, run `tests/yara.sh`.
