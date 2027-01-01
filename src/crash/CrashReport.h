#pragma once

namespace crashreport {
// `reverseme crashreport <dump> | --watch <folder> [options]`: options start at argv[2].
int Run(int argc, char** argv);
}
