#!/bin/bash
# tests/go_abi.sh -- Go's register calling convention: `go --abi` against the program's own debug information (tests/_go_abi_oracle.go
# applies Go's rules to the DWARF types), for every function, and the decompiled text of known functions.
#   GO_BIN=<reverseme>   the binary under test (default build/reverseme)
#   GOS="a b"            the go commands to build with, 1.17 or later (default: go on PATH); none installed: skipped
# The programs are Windows ones, built here and only read.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; BIN="${GO_BIN:-$ROOT/build/reverseme}"; W="$(mktemp -d)"; trap 'chmod -R u+w "$W"; rm -r "$W"' EXIT
pass=0; fail=0; ok() { echo "ok    $1"; pass=$((pass+1)); }; bad() { echo "FAIL  $1"; fail=$((fail+1)); }
GOS="${GOS:-go}"; have=""; for g in $GOS; do command -v "$g" > /dev/null && have="$have $g"; done
[ -n "$have" ] || { echo "skip  no Go toolchain installed"; exit 0; }
export GOCACHE="${GO_TEST_CACHE:-$W/cache}" GOPATH="$W/gopath" GOFLAGS= GO111MODULE=on GOTOOLCHAIN=local REVERSEME_ROOT="$W/root" REVERSEME_ANNOT_DIR="$W/ann"
mkdir -p "$W/src" "$W/oracle" "$W/root/.reverseme" "$W/ann"; printf 'module example.com/shapes\n\ngo 1.17\n' > "$W/src/go.mod"
cat > "$W/src/main.go" <<'G'
package main

import (
	"errors"
	"fmt"
	"os"
)

type Shape interface {
	Area() float64
	Name(prefix string, n ...int) (string, error)
}
type Square struct {
	ID   uint32
	Tags []string
	Side float64
}

//go:noinline
func (s *Square) Area() float64 { return s.Side * s.Side }

//go:noinline
func (s *Square) Name(prefix string, n ...int) (string, error) {
	if len(n) == 0 {
		return "", errors.New("none")
	}
	return prefix + s.Tags[0], nil
}

//go:noinline
func mix(a int, x float64, b string, y float32, c bool) (int, float64) {
	if c {
		return a + len(b), x
	}
	return a, float64(y)
}

//go:noinline
func many(a, b, c, d, e, f, g, h, i, j, k int) int { return a + b*c - d + e*f - g + h*i - j*k }

//go:noinline
func show(s Shape) { fmt.Println(s.Area()); fmt.Println(s.Name("a", 1)) }

func main() {
	s := &Square{ID: 7, Tags: os.Args, Side: 3}
	show(s)
	n, f := mix(len(os.Args), s.Side, os.Args[0], 2, len(os.Args) > 1)
	fmt.Println(n, f, many(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, n))
}
G
cp "$ROOT/tests/_go_abi_oracle.go" "$W/oracle/oracle.go"; first="${have# }"; first="${first%% *}"
(cd "$W/oracle" && "$first" build -o "$W/check" oracle.go) || { echo "FAIL  the oracle does not build"; exit 1; }
text() { "$BIN" func "$exe" "main.$1" 2> /dev/null; }
has() { if grep -qF -- "$3" <<< "$2"; then ok "$v: $1"; else bad "$v: $1: no '$3' in:"; sed 's/^/        /' <<< "$2"; fi; }
hasnt() { if grep -qE -- "$3" <<< "$2"; then bad "$v: $1: '$3' in the text"; else ok "$v: $1"; fi; }
for g in $have; do
    v="$("$g" version | cut -d' ' -f3)"; exe="abi-$v.exe"; vcs=-buildvcs=false; case "$v" in go1.17*) vcs="";; esac
    (cd "$W/src" && GOOS=windows GOARCH=amd64 "$g" build $vcs -o "$W/$exe" .) || { bad "$v: build"; continue; }
    printf '%s\t%s\n' "$exe" "$W/$exe" >> "$W/root/.reverseme/dllpaths.txt"
    "$BIN" go "$W/$exe" --abi --json > "$W/abi.json" 2> /dev/null || { bad "$v: go --abi"; continue; }
    read -r _ a an _ r rn < <("$W/check" "$W/$exe" "$W/abi.json" 2> "$W/diff.txt")
    if [ "${an:-0}" -gt 1000 ] && [ $((a * 100)) -ge $((an * 96)) ]; then ok "$v: argument registers: $a of $an functions right"; else bad "$v: argument registers: ${a:-0} of ${an:-0}"; grep ^args "$W/diff.txt" | head -5; fi
    case "$v" in
    go1.17*|go1.18*) ;;                                       # their debug information leaves out results without a name
    *) if [ "${rn:-0}" -gt 1000 ] && [ $((r * 100)) -ge $((rn * 96)) ]; then ok "$v: result registers: $r of $rn functions right"; else bad "$v: result registers: ${r:-0} of ${rn:-0}"; grep ^results "$W/diff.txt" | head -5; fi;;
    esac
    case "$v" in go1.17*|go1.18*) sed -i '/^results/d' "$W/diff.txt";; esac
    if grep -q ' main\.' "$W/diff.txt"; then bad "$v: the program's own functions"; grep ' main\.' "$W/diff.txt"; else ok "$v: every function of package main"; fi
    "$BIN" go "$W/$exe" --apply > /dev/null 2>&1
    t="$(text '(*Square).Name')"; has "a string constant with its length" "$t" '"none"'; has "four results" "$t" 'return __results('; has "the result of a call, second register" "$t" '__result(2)'; hasnt "no stack growth in the text" "$t" 'morestack'
    t="$(text '(*Square).Area')"; has "a float result" "$t" 'double __fastcall'
    t="$(text show)"; has "a slice built on the stack is one object" "$t" '[4] __attribute__'; has "a string argument" "$t" '"a", 1'
    t="$(text main)"; has "main returns nothing" "$t" 'void __fastcall main_main(void)'
    t="$(text many)"; has "arguments past the ninth, on the stack" "$t" 'a11'
done
"$BIN" go "$BIN" --abi > /dev/null 2>&1 && bad "a program that is not Go is refused" || ok "a program that is not Go is refused"
echo "go_abi: $pass passed, $fail failed"; [ "$fail" = 0 ]
