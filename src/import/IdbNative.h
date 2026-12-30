#pragma once
// import/IdbNative.h -- native (no idalib / no Python) reader for IDA .idb / .i64 databases.
//
// Parses the on-disk database directly into the neutral rm-import-v1 `Doc` (import/Doc.h), so
// `import <module> --from ida <db.i64>` works with no IDA, idalib, or Python present.
//
// Supports the IDA 9.x ("v910") container -- the format the current IDA writes -- with uncompressed
// sections (the common case). Older (<=8.x) containers and zstd/zlib-compressed sections are not yet
// handled; ParseIdbNative returns false with an explanatory `err` so the caller can fall back to idalib.
//
#include <string>

namespace rmimport {
struct Doc;

// Fill `d` (names, functions, comments, image base, input sha256/md5) from the IDA database at `path`.
// Returns true on success. On false, `err` explains why (and whether a fallback is sensible).
bool ParseIdbNative(const std::string& path, Doc& d, std::string& err);

// True if `path` looks like an IDA database this native reader recognizes (magic IDA0/IDA1/IDA2).
bool IsIdbFile(const std::string& path);
}
