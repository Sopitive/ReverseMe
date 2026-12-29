# SQLite amalgamation (vendored)

`sqlite3.c` and `sqlite3.h` are the unmodified SQLite amalgamation, version **3.54.0**
(released 2026-07-24), used by the `db` and `sql` verbs (src/sql, docs/SQL.md). Both the
Linux and the Windows build compile `sqlite3.c` into the executable; no system libsqlite3
is used.

| | |
|---|---|
| Source | https://sqlite.org/2026/sqlite-amalgamation-3540000.zip |
| Archive size | 2,990,479 bytes |
| Archive SHA3-256 (as published on https://sqlite.org/download.html) | `7b670a62fdfbd672b75fef004cb703c8a3e87d3a5cc7d675b4a08337004a2d93` |
| sqlite3.c SHA-256 | `2da161e310ef0aba3465f22a4d12b8a43723236f0942fa76e8aac523c3317243` |
| sqlite3.h SHA-256 | `cd20a2877bc82b94e36c1093b727dd87cfa3c1d581aac6e240925535cbd90166` |

Only `sqlite3.c` and `sqlite3.h` were taken from the archive (not `shell.c` or
`sqlite3ext.h`).

## Licence

SQLite is in the public domain (https://sqlite.org/copyright.html). The header of
`sqlite3.c` carries the dedication:

    The author disclaims copyright to this source code.  In place of
    a legal notice, here is a blessing:

       May you do good and not evil.
       May you find forgiveness for yourself and forgive others.
       May you share freely, never taking more than you give.

## Build

`build.sh` compiles it as its own C translation unit with
`-DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0
-DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_FTS5`
(FTS5 is what `reverseme code` and `fn_fts` use; `SELECT sqlite_compileoption_used('ENABLE_FTS5')` is 1). On Windows it is compiled
WITHOUT the force-included `src/compat/win/rm_win_posix.h` (that header turns `rename(a,b)`
and other POSIX names into macros, which would rewrite SQLite's own code).

To update: download the new amalgamation zip from sqlite.org, check its SHA3-256 against
the value on the download page, copy the two files over these, and update the table above
and `tools/release/THIRD_PARTY_HEADER.txt`.
