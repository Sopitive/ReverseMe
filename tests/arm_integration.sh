#!/usr/bin/env bash
# Integration fixture shared by the CLI, desktop SQL queries and the stdio MCP server.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export REVERSEME_CACHE_DIR="$tmp/cache"
export REVERSEME_PROFILE="$tmp/profile"
mkdir -p "$tmp/Demo.app/Contents/MacOS"
cat >"$tmp/test.s" <<'ASM'
.text
.globl _main, _sum, _field
_main:
    stp x29, x30, [sp,#-16]!
    adrp x0, Lgreeting@PAGE
    add x0, x0, Lgreeting@PAGEOFF
    bl _print_line
    bl _sum
    ldp x29, x30, [sp],#16
    ret
_sum:
    add w0, w0, w1
    ret
_field:
    ldr x8, [x0, #16]
    ldrb w0, [x0, #24]
    add x0, x0, x8
    ret
.section __TEXT,__cstring,cstring_literals
Lgreeting:
    .asciz "Friendly Arm Test"
.data
    .short 87,105,100,101,84,101,115,116,0
ASM
clang -target arm64-apple-macos11 -c "$tmp/test.s" -o "$tmp/test.o"
ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup -o "$tmp/thin" "$tmp/test.o"
cat >"$tmp/demo.c" <<'C'
const char label[] = "Aarch64 example";
int twice(int a) { return a+a; }
C
clang -target aarch64-linux-gnu -c "$tmp/demo.c" -o "$tmp/demo.o"
ld.lld -shared "$tmp/demo.o" -o "$tmp/demo.so"
python3 - "$cli" "$tmp" <<'PY'
import json, os, pathlib, struct, subprocess, sys
cli, tmp = os.path.abspath(sys.argv[1]), pathlib.Path(sys.argv[2])
thin = (tmp/"thin").read_bytes()
app = tmp/"Demo.app"
binary = app/"Contents/MacOS/Demo"
binary.write_bytes(struct.pack(">7I",0xcafebabe,1,0x100000c,0,4096,len(thin),12).ljust(4096,b"\0")+thin)
(tmp/"profile").write_text(f"dll={binary}\n")
def run(verb,*args,module="Demo",ok=True):
    p=subprocess.run([cli,verb,module,*args],capture_output=True,text=True,timeout=20)
    assert (p.returncode==0)==ok,(verb,args,p.stderr,p.stdout[:300])
    return p.stdout
def get(verb,*args,**opts):
    return json.loads(run(verb,*args,"--json",**opts))
assert get("triage",module=app)["arch"]=="ARM64"
assert get("sections",module=tmp/"demo.so")["format"]=="ELF"
assert get("strings","example",module=tmp/"demo.so")["count"]==1
assert any(x["name"]=="twice" for x in get("exports",module=tmp/"demo.so")["exports"])
assert any(x["name"]=="_sum" for x in get("exports")["exports"])
assert any(x["name"]=="_print_line" and x["stub_rva"] for x in get("imports")["imports"])
assert get("strings","friendly","--section","__cstring")["strings"][0]["text"]=="Friendly Arm Test"
assert get("strings","WideTest","--utf16")["count"]==1
section=next(s for s in get("sections")["sections"] if s["name"]=="__text")
assert int(section["ptr_to_raw"],16)==int(section["rva"],16)+4096
f=get("explain","sum")
assert f["section"]=="__text" and f["name"]=="_sum"
assert f["callers"][0]["name"]=="_main"
main=get("explain","main")
assert any(c["name"]=="_sum" for c in main["calls"])
assert main["strings"][0]["text"]=="Friendly Arm Test"
raw=get("readstatic","sum","8")
assert bytes.fromhex(raw["hex"])==binary.read_bytes()[raw["offset"]:raw["offset"]+8]
run("readstatic","sum","16777217",ok=False)
assert "uint64_t" in get("func","field","--types")["inferred_fields"]
insns=[json.loads(x) for x in run("func","sum","--raw","--json").splitlines()]
assert insns[0]["t"]=="fn" and bytes.fromhex(insns[1]["bytes"])==bytes.fromhex(raw["hex"])[:4]
lm=[json.loads(x) for x in run("func","sum","--linemap","--devirt=local").splitlines()]
assert lm[0]["t"]=="fn" and lm[-1]["t"]=="rev" and lm[-1]["map"]
assert len(get("func","sum","--asm","--around",f["va"],"--ctx","0")["instructions"])==1
index=get("index")
assert pathlib.Path(index["path"]).exists()
run("index","--quiet")
q="SELECT f.rva,f.size,f.display,(f.name IS NOT NULL) AS named,COALESCE(c.n,0) AS fan_in FROM functions f LEFT JOIN (SELECT dst,count(*) n FROM xrefs WHERE kind IN ('call','tail') GROUP BY dst) c ON c.dst=f.rva ORDER BY f.rva"
assert next(row for row in get("sql",q) if row["display"]=="_sum")["fan_in"]==1
meta,sections,refs,strings=get("sql","select value from meta where key='image_base_int';select max(rva+vsize) as e from sections;select * from import_refs;select * from string_refs")
assert int(meta[0]["value"])==0x100000000 and sections[0]["e"] and refs and strings
run("sql","delete from functions",ok=False)
assert get("sql","select count(*) as n from functions")[0]["n"]==index["functions"]
server=subprocess.Popen([cli,"mcp","--root",tmp],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
def rpc(i,method,params):
    msg=dict(jsonrpc="2.0",method=method,params=params)
    if i: msg["id"]=i
    print(json.dumps(msg),file=server.stdin,flush=True)
    if i:
        reply=json.loads(server.stdout.readline())
        assert "result" in reply and not reply["result"].get("isError"),reply
        return reply["result"]
rpc(1,"initialize",dict(protocolVersion="2025-03-26",capabilities={},clientInfo=dict(name="test",version="1")))
rpc(None,"notifications/initialized",{})
for i,(name,args) in enumerate([
    ("functions",{}), ("decompile",dict(function="field",types=True)),
    ("decompile",dict(function="sum",linemap=True)),("disasm",dict(function="sum",around=f["va"])),
    ("xrefs",dict(target="sum")), ("callers",dict(function="sum")), ("callees",dict(function="main")),
    ("calltree",dict(function="main")),("explain",dict(target="sum")),("strings",dict(pattern="friendly")),
    ("sql",dict(query="select count(*) from functions")),("triage",{})],2):
    rpc(i,"tools/call",dict(name=name,arguments=dict(module="Demo",**args)))
server.stdin.close()
assert server.wait(timeout=10)==0
print("ARM image tables, GUI queries, line maps and MCP passed")
PY
if [[ ${2:-} == --gui ]]; then
    unset REVERSEME_PROFILE
    lib="$root/gui/target/release"
    rustc --edition=2021 "$root/tests/arm_gui.rs" --extern "reverseme_gui=$lib/libreverseme_gui.rlib" \
        -L "dependency=$lib/deps" -o "$tmp/gui-check"
    "$tmp/gui-check" "$(realpath "$cli")" "$tmp/project" "$tmp/Demo.app"
fi
