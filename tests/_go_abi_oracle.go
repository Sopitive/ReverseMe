// tests/_go_abi_oracle.go -- what registers each function of a Go program (with DWARF) takes and returns, by the rules of Go's
// abi-internal.md applied to the types in its debug information. Independent of ReverseMe; used by tests/go_abi.sh.
//   oracle <program.exe>                  0xVA<TAB>name<TAB>arguments<TAB>results, e.g. "i0:8 i1:8 x0:8"
//   oracle <program.exe> <listing.json>   compares `reverseme go <program.exe> --abi --json`: "args RIGHT ALL results RIGHT ALL",
//                                         the differences on stderr
package main

import (
	"debug/dwarf"
	"debug/pe"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type part struct {
	size int64
	flt  bool
}

// the scalar pieces of a value; false when it cannot go in registers at all
func flatten(t dwarf.Type, out *[]part) bool {
	switch x := t.(type) {
	case *dwarf.TypedefType:
		return flatten(x.Type, out)
	case *dwarf.QualType:
		return flatten(x.Type, out)
	case *dwarf.StructType:
		for _, f := range x.Field {
			if !flatten(f.Type, out) {
				return false
			}
		}
		return true
	case *dwarf.ArrayType:
		if x.Count == 0 {
			return true
		}
		return x.Count == 1 && flatten(x.Type, out)
	case *dwarf.FloatType:
		*out = append(*out, part{x.ByteSize, true})
	case *dwarf.ComplexType:
		*out = append(*out, part{x.ByteSize / 2, true}, part{x.ByteSize / 2, true})
	default:
		n := t.Size()
		if n < 0 {
			n = 8
		}
		*out = append(*out, part{n, false})
	}
	return true
}

func assign(ts []dwarf.Type) string {
	i, x := 0, 0
	var s []string
	for _, t := range ts {
		if t.Size() == 0 {
			continue
		}
		var ps []part
		ok := flatten(t, &ps)
		a, b := i, x
		var mine []string
		for _, p := range ps {
			if p.flt {
				mine = append(mine, fmt.Sprintf("x%d:%d", b, p.size))
				b++
			} else {
				mine = append(mine, fmt.Sprintf("i%d:%d", a, p.size))
				a++
			}
		}
		if ok && a <= 9 && b <= 15 {
			i, x = a, b
			s = append(s, mine...)
		} else {
			s = append(s, "stack")
		}
	}
	return strings.Join(s, " ")
}

type fn struct{ name, args, results string }

var regs = map[string]string{"rax": "i0", "rbx": "i1", "rcx": "i2", "rdi": "i3", "rsi": "i4", "r8": "i5", "r9": "i6", "r10": "i7", "r11": "i8"}

// the registers alone: what is passed on the stack has its own rules
func only(s string) string {
	var out []string
	for _, p := range strings.Fields(s) {
		n := strings.SplitN(p, ":", 2)[0]
		if r, ok := regs[n]; ok {
			n = r
		} else if strings.HasPrefix(n, "xmm") {
			n = "x" + n[3:]
		}
		if !strings.HasPrefix(n, "stack") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func compare(truth map[uint64]fn, listing string) {
	b, err := os.ReadFile(listing)
	if err != nil {
		panic(err)
	}
	var got struct {
		Functions []struct {
			Va, Name, Args, Results, Kind string
			Noreturn                      bool
		}
	}
	if err := json.Unmarshal(b, &got); err != nil {
		panic(err)
	}
	var a, an, r, rn int
	for _, g := range got.Functions {
		va, _ := strconv.ParseUint(g.Va, 0, 64)
		t, ok := truth[va]
		if !ok || g.Kind != "" {
			continue
		}
		an++
		if only(t.args) == only(g.Args) {
			a++
		} else {
			fmt.Fprintf(os.Stderr, "args     %s: is %q, listed %q\n", g.Name, t.args, g.Args)
		}
		if g.Noreturn {
			continue
		}
		rn++
		if only(t.results) == only(g.Results) {
			r++
		} else {
			fmt.Fprintf(os.Stderr, "results  %s: is %q, listed %q\n", g.Name, t.results, g.Results)
		}
	}
	fmt.Println("args", a, an, "results", r, rn)
}

func main() {
	truth := map[uint64]fn{}
	emit := func(va uint64, name, args, results string) { truth[va] = fn{name, args, results} }
	if len(os.Args) < 3 {
		emit = func(va uint64, name, args, results string) { fmt.Printf("0x%X\t%s\t%s\t%s\n", va, name, args, results) }
	} else {
		defer func() { compare(truth, os.Args[2]) }()
	}
	f, err := pe.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	d, err := f.DWARF()
	if err != nil {
		panic(err)
	}
	r := d.Reader()
	for {
		e, err := r.Next()
		if e == nil || err != nil {
			break
		}
		if e.Tag != dwarf.TagSubprogram {
			continue
		}
		pc, ok := e.Val(dwarf.AttrLowpc).(uint64)
		o := e
		name, _ := e.Val(dwarf.AttrName).(string)
		abs, isAbs := e.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset)
		if isAbs { // the names, types and order are on the abstract function
			q := d.Reader()
			q.Seek(abs)
			o, _ = q.Next()
			name, _ = o.Val(dwarf.AttrName).(string)
		}
		var in, out []dwarf.Type
		scan := func(from *dwarf.Entry, own bool) { // own: only what the function does not take from its abstract entry (unnamed results)
			if !from.Children {
				return
			}
			q := d.Reader()
			q.Seek(from.Offset)
			q.Next()
			for depth := 0; ; {
				c, err := q.Next()
				if c == nil || err != nil || (c.Tag == 0 && depth == 0) {
					break
				}
				if c.Tag == 0 {
					depth--
					continue
				}
				if depth == 0 && c.Tag == dwarf.TagFormalParameter && !(own && c.Val(dwarf.AttrAbstractOrigin) != nil) {
					if to, has := c.Val(dwarf.AttrType).(dwarf.Offset); has {
						if t, err := d.Type(to); err == nil {
							if v, _ := c.Val(dwarf.AttrVarParam).(bool); v {
								out = append(out, t)
							} else {
								in = append(in, t)
							}
						}
					}
				}
				if c.Children {
					depth++
				}
			}
		}
		scan(o, false)
		if isAbs {
			scan(e, true)
		}
		if ok && pc != 0 {
			emit(pc, name, assign(in), assign(out))
		}
		r.SkipChildren()
	}
}
