#pragma once
// sdk/RefBuildCmd.h -- `sdk refbuild <lib> ...`: fetch a public-source library, compile it, link it, and write its
// symbol map as a reference build (ref.dll + ref.json + ref.names.tsv + ref.meta). Native: sdk/RefBuild.cpp.
// argv[2] is "refbuild"; argv[3..] are the library and its flags.

namespace sdkverb {

int CmdRefBuild(int argc, char** argv);
// `sdk match <image> ...`: the functions of an image that a library's own source reproduces. Native: sdk/LibMatch.cpp.
int CmdLibMatch(int argc, char** argv);

} // namespace sdkverb
