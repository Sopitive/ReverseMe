#!/bin/bash
# tests/go_types.sh -- `go --types / --itabs / --lines / --c` against what a Go program says about itself through reflection.
#   GO_BIN=<reverseme>   the binary under test (default build/reverseme)
#   GOS="a b"            the go commands to build with (default: go on PATH); none installed: skipped
# Builds stripped programs for Linux, Windows and macOS (only the Linux one is run, to print the truth) in a temporary folder.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; BIN="${GO_BIN:-$ROOT/build/reverseme}"; W="$(mktemp -d)"; trap 'chmod -R u+w "$W"; rm -r "$W"' EXIT
pass=0; fail=0; ok() { echo "ok    $1"; pass=$((pass+1)); }; bad() { echo "FAIL  $1"; fail=$((fail+1)); }
GOS="${GOS:-go}"; have=""; for g in $GOS; do command -v "$g" > /dev/null && have="$have $g"; done
[ -n "$have" ] || { echo "skip  no Go toolchain installed"; exit 0; }
mkdir "$W/src"; printf 'module example.com/shapes\n\ngo 1.17\n' > "$W/src/go.mod"
cat > "$W/src/main.go" <<'G'
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
)

type Color int

func (c Color) String() string { return [...]string{"red", "blue"}[c] }

type Shape interface {
	Area() float64
	Name(prefix string, n ...int) (string, error)
}
type Base struct {
	ID   uint32 `json:"id" db:"pk"`
	tags []string
}
type Lookup map[string][]Color

func (l Lookup) Len() int { return len(l) }

type Empty struct{}
type Square struct {
	Base
	Side  float64
	Inner *Square
	Look  Lookup
	Pipe  chan<- int
	Fn    func(int, ...string) error
	Grid  [3][4]uint8
	Any   interface{}
	W     io.Writer
	small bool
	Cplx  complex128
	Anon  struct{ A, B int16 }
	Err   *errorString
	_     int32
	None  Empty
	class uint16
}
type errorString struct{ s string }

func (e *errorString) Error() string { return e.s }
func (s *Square) Area() float64      { return s.Side * s.Side }
func (s *Square) Name(prefix string, n ...int) (string, error) {
	if len(n) == 0 {
		return "", errors.New("none")
	}
	return prefix + s.tags[0], nil
}
func (b Base) Tag(i int) string { return b.tags[i] }

//go:noinline
func use(sh Shape) { sh.Area(); sh.Name("a", 1) }

func main() {
	s := &Square{Base: Base{ID: 7, tags: os.Args}, Err: &errorString{"x"}}
	var sh Shape = s
	use(sh)
	fmt.Fprintln(io.Discard, sh, Color(1), s.Err)
	var out []string
	for _, v := range []interface{}{*s, Base{}, Color(0), Lookup{}, errorString{}, Empty{}} {
		t := reflect.TypeOf(v)
		out = append(out, fmt.Sprintf("T %s %s %d", t, t.Kind(), t.Size()))
		if t.Kind() == reflect.Struct {
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				out = append(out, fmt.Sprintf("F %s %d %s %s %v %s", t, f.Offset, f.Name, f.Type, f.Anonymous, f.Tag))
			}
		}
		for _, x := range []reflect.Type{t, reflect.PtrTo(t)} {
			for i := 0; i < x.NumMethod(); i++ {
				out = append(out, fmt.Sprintf("M %s %s", t, x.Method(i).Name))
			}
		}
	}
	sort.Strings(out)
	last := ""
	for _, l := range out {
		if l != last {
			fmt.Println(l)
		}
		last = l
	}
}
G
cat > "$W/read.py" <<'P'
import json, sys
d = json.load(open(sys.argv[1])); out = set(); kinds = ("struct", "interface")
for t in d["types"]:
    n = t["name"].replace("example.com/shapes.", "main.")
    if n not in ("main.Square", "main.Base", "main.Color", "main.Lookup", "main.errorString", "main.Empty"): continue
    k = t["is"] if t["is"] in kinds else "map" if t["is"].startswith("map[") else t["is"]
    out.add(f"T {n} {k} {t['size']}")
    for f in t["fields"]: out.add(f"F {n} {f['offset']} {f['name']} {f['type']} {str(f['embedded']).lower()} {f['tag']}")
    for m in t["methods"]: out.add(f"M {n} {m['name']}")
print("\n".join(sorted(out)))
P
export GOFLAGS="-mod=mod -buildvcs=false" GOTOOLCHAIN=local GOPROXY=off GOTELEMETRY=off GOENV=off CGO_ENABLED=0 GOPATH="$W/gopath" GOCACHE="${GO_TEST_CACHE:-$W/gocache}"
first=$(grep -n 'func (s \*Square) Name' "$W/src/main.go" | cut -d: -f1)      # the function's 5 lines after that one hold code
for go in $have; do
  v="$(GOFLAGS= "$go" version | awk '{print $3}')"; export GOFLAGS="-mod=mod -buildvcs=false"; (cd "$W/src" && "$go" env GOFLAGS > /dev/null 2>&1 && "$go" list > /dev/null 2>&1) || export GOFLAGS=-mod=mod   # -buildvcs came with 1.18
  (cd "$W/src" && "$go" build -trimpath -ldflags "-s -w" -o "$W/amd64" . && "$W/amd64" | LC_ALL=C sort > "$W/truth") || { bad "$v: the sample does not build"; continue; }
  [ "$(wc -l < "$W/truth")" -ge 30 ] || { bad "$v: the sample printed too little"; continue; }
  for t in linux/amd64 linux/386 windows/amd64 darwin/arm64 pie; do
    f="$W/bin"; if [ $t = pie ]; then set -- linux amd64 -buildmode=pie; else set -- ${t%/*} ${t#*/}; fi
    (cd "$W/src" && GOOS=$1 GOARCH=$2 "$go" build ${3:-} -trimpath -ldflags "-s -w" -o "$f" .) || { bad "$v $t: does not build"; continue; }
    "$BIN" go "$f" --types --json > "$W/types.json" 2> "$W/err" && python3 -I "$W/read.py" "$W/types.json" | LC_ALL=C sort > "$W/got"
    if [ $t = linux/386 ]; then cut -d' ' -f1,2,4- "$W/got" | grep '^[FM]' > "$W/a"; cut -d' ' -f1,2,4- "$W/truth" | grep '^[FM]' > "$W/b"; else cp "$W/got" "$W/a"; cp "$W/truth" "$W/b"; fi   # 32-bit: other sizes and offsets
    LC_ALL=C sort -o "$W/a" "$W/a"; LC_ALL=C sort -o "$W/b" "$W/b"
    cmp -s "$W/a" "$W/b" && ok "$v $t: $(wc -l < "$W/b") facts about types, fields and methods agree" || { bad "$v $t: types differ"; cat "$W/err"; diff "$W/a" "$W/b" | head -8; }
    "$BIN" go "$f" --itabs --match main. > "$W/it" 2>&1; grep -A2 'Square as .*Shape$' "$W/it" | grep -q 'Name = 0x[0-9A-F]* main.(\*Square).Name$' && ok "$v $t: interface table" || { bad "$v $t: interface table"; head -5 "$W/it"; }
    "$BIN" go "$f" --lines --match 'main.(*Square).Name' > "$W/ln" 2>&1; grep -q "main.go:$first-$((first+4))$" "$W/ln" && ok "$v $t: file and lines" || { bad "$v $t: file and lines"; cat "$W/ln"; }
    "$BIN" go "$f" --c > "$W/t.h" 2>/dev/null
    if [ $t != linux/386 ] && command -v g++ > /dev/null; then
      { echo '#include <cstdint>'; echo '#include <cstddef>'; cat "$W/t.h"; for l in "$W/truth"; do awk '$1=="T" && $3=="struct" && $4>0 { n=$2; sub(/^main\./,"",n); print "static_assert(sizeof(struct PFX" n ")==" $4 ");" } $1=="F" && $4!="_" && $4!="None" && $4!="class" && $2=="main.Square" { print "static_assert(offsetof(struct PFXSquare," $4 ")==" $3 ");" }' "$l"; done; } > "$W/t.cpp"
      p=$(grep -o 'struct [a-z_A-Z]*_Square {\|struct [a-zA-Z_]*main_Square {' "$W/t.h" | head -1 | sed 's/struct //;s/Square {//'); sed -i "s/PFX/$p/g" "$W/t.cpp"
      g++ -std=c++20 -fsyntax-only -Wno-invalid-offsetof "$W/t.cpp" 2> "$W/cc" && ok "$v $t: the C header compiles with Go's sizes and offsets" || { bad "$v $t: C header"; head -5 "$W/cc"; }
    fi
  done
done
echo "go_types: $pass passed, $fail failed"; [ $fail = 0 ]
