#!/usr/bin/env bash
# tests/pdb_write.sh [path/to/reverseme] -- PDB files we write, read back by LLVM's tools (llvm-pdbutil, llvm-symbolizer) and by our own reader:
# the writer alone with every record form and up to 50,000 functions, then `export --to pdb` with names and types given to a program.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="$W" REVERSEME_NO_PREFETCH=1 TMPDIR="$W"
tool() { command -v "$1" || ls /usr/lib/llvm-*/bin/"$1" 2>/dev/null | tail -1; }
LD="$(tool lld-link)"; PU="$(tool llvm-pdbutil)"; SY="$(tool llvm-symbolizer)"; RO="$(tool llvm-readobj)"
for t in "$LD" "$PU" "$SY" "$RO"; do [ -n "$t" ] || { echo "SKIP  LLVM's PDB tools are not installed"; exit 0; }; done
cat > "$W/p.c" <<'C'
__asm__(".text\n.globl code\ncode:\n.fill 16*50000,1,0x90\n"); int code(void); int table[64] = { 1 }; int _fltused; struct item *g_first;
__declspec(dllexport) __declspec(noinline) int weigh(int *p, int k) { int s = 0; for (int i = 0; i < k; ++i) s += p[i] * table[i & 63]; return s; }
__declspec(dllexport) int f(int *p) { return weigh(p, 5) + weigh(p + 1, 3) + code() + (g_first != 0); }
int __stdcall DllMain(void *a, unsigned b, void *c) { return 1; }
C
clang --target=x86_64-pc-windows-msvc -fno-builtin -O1 -w -c "$W/p.c" -o "$W/p.obj" && "$LD" /dll /nodefaultlib /entry:DllMain /debug "/out:$W/p.dll" "$W/p.obj" > "$W/link" 2>&1 || { echo "FAIL  cannot build the program"; cat "$W/link"; exit 1; }
"$LD" /dll /nodefaultlib /entry:DllMain "/out:$W/bare.dll" "$W/p.obj" > "$W/link" 2>&1
cat > "$W/rt.c" <<'C'
int _fltused; enum rt_rank { RT_NONE, RT_LOW = -4, RT_HIGH = 90000 }; union rt_bits { unsigned u; float f; }; struct rt_vec { float x, y, z; };
struct rt_node { struct rt_node *next, *prev; struct rt_vec at; enum rt_rank rank; union rt_bits bits; short grid[3][4]; double weight; unsigned char tag[5]; const char *name; void **slots; };
struct rt_node rt_first; enum rt_rank rt_mode;
__declspec(dllexport) float rt_dot(struct rt_vec *a, struct rt_vec *b) { return a->x * b->x + a->y * b->y + a->z * b->z; }
__declspec(dllexport) enum rt_rank rt_rank_of(struct rt_node *n, int deep) { while (deep-- && n->next) n = n->next; return n->rank; }
__declspec(dllexport) double rt_total(struct rt_node **list, unsigned count, double start) { for (unsigned i = 0; i < count; ++i) start += list[i]->weight + list[i]->bits.f; return start; }
int __stdcall DllMain(void *a, unsigned b, void *c) { rt_first.next = &rt_first; rt_mode = RT_HIGH; return 1; }
C
clang --target=x86_64-pc-windows-msvc -g -gcodeview -O1 -w -c "$W/rt.c" -o "$W/rt.obj" && "$LD" /dll /nodefaultlib /entry:DllMain /debug "/out:$W/rt.dll" "$W/rt.obj" > "$W/link" 2>&1 || { echo "FAIL  cannot build the second program"; cat "$W/link"; exit 1; }
clang++ -std=c++20 -O1 -w -I "$ROOT/src" "$ROOT/tests/pdb_write.cpp" "$ROOT/src/pdb/PdbWrite.cpp" -o "$W/w" || { echo "FAIL  the writer does not compile"; exit 1; }
python3 -I "$ROOT/tests/pdb_write.py" "$B" "$W" "$PU" "$SY" "$RO"
