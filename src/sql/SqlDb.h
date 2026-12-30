#pragma once
// sql/SqlDb.h -- the `db` and `sql` verbs (docs/SQL.md): the analysis as a read-only SQLite
// database. Included by Cli.cpp after NativeBridge.h, ClassModel.h, types/CliHook.h and
// SigsVerb.h (it reuses their statics); sqlite3.c itself is its own C TU (build.sh).
#include "sql/Build.h"
#include "sql/Insns.h"
#include "code/CodeSchema.h"
#include "sql/Inlines.h"
#include "sql/Sdk.h"
#include "sql/Devirt.h"
#include "sql/Rpc.h"
#include "sql/Etw.h"
#include "sql/Driver.h"
#include "sql/MapSyms.h"
#include "sql/Query.h"

static int RunDb(int argc, char** argv)  { return sqlq::RunDb(argc, argv); }
static int RunSql(int argc, char** argv) { return sqlq::RunSql(argc, argv); }
