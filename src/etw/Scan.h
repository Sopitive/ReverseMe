#pragma once
// etw/Scan.h -- `etw scan <dir|glob>...`: manifests and TraceLogging providers of many binaries on a thread pool.
#include "etw/Args.h"

namespace etw {
int RunScan(const Args& a);
} // namespace etw
