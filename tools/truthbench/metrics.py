"""Absolute (reference-free) text metrics of one engine's pseudocode against ground truth.

    from metrics import score_function
    score_function(text, truth_rec, resolve)   ->  {metric: value}

The same rules for every engine (dc, IDA, Ghidra): the text is parsed as C-ish pseudocode, never through
an engine's own syntax tree. `resolve(name)` maps an identifier the engine printed to an RVA (its own
declarations / name map) or None. Metrics (None = not applicable to this function):
  sig_nparams     parameter count equals the ABI count (`this` and a hidden struct-return pointer count)
  sig_void        return void vs non-void agrees
  sig_ret_class   return class (int / ptr / float) and width agree;  sig_ret_sign: signedness too
  sig_param_class share of parameters whose class (int / ptr / float) agrees (by position)
  sig_param_width share whose class and width agree;  sig_param_sign: class, width and signedness
  callee_recall / callee_precision   direct callees (corpus functions by RVA, library calls by name)
  call_args       share of printed call sites to a corpus callee whose argument count is the callee's
  vcall_slot      share of the indirect calls through `[reg + slot]` (vtable / function-pointer table) whose slot offset
                  appears in a printed indirect call (`+ 16`, `->field` at that offset); each printed call used once
  icall_args      share of the indirect calls' true argument counts found among the printed ones
  field_rate      struct accesses printed as `p->f` / `s.f` out of field + raw `*(T *)(p + n)` accesses
  offset_ok       share of raw / named-by-offset accesses whose offset is a real field offset
  gotos, labels, casts, raw_derefs, vars, max_depth, while1, lines, line_ratio (lines / source lines)
  loops_ok        the function has a loop iff the source has one;  switch_ok: same for switch
  const_recall, string_recall   source constants / strings the machine code holds, present in the text
"""
import re

INT_W = {}
for names, w in (("char signed_char unsigned_char _BYTE byte undefined undefined1 uchar uint8 int8 sint8 _BOOL1 bool _Bool "
                  "BYTE __int8 sbyte uint1 CHAR", 1),
                 ("short unsigned_short _WORD word undefined2 ushort uint16 int16 sint16 _BOOL2 WORD __int16 wchar_t wchar16 "
                  "uint2", 2),
                 ("int unsigned_int unsigned signed _DWORD dword undefined4 uint uint32 int32 sint32 _BOOL4 BOOL DWORD LONG "
                  "ULONG long unsigned_long ulong __int32 int4 uint4 HRESULT errno_t undefined3", 4),
                 ("__int64 unsigned___int64 _QWORD qword undefined8 longlong ulonglong uint64 int64 sint64 _BOOL8 size_t "
                  "SIZE_T ULONG_PTR LONG_PTR long_long unsigned_long_long __time64_t time_t QWORD uintptr_t intptr_t "
                  "ptrdiff_t undefined5 undefined6 undefined7 int3 int5 int6 int7 uint3 uint5 uint6 uint7", 8)):
    for n in names.split():
        INT_W[n] = w
UNSIGNED = set("unsigned_char _BYTE byte undefined undefined1 uchar uint8 _BOOL1 bool _Bool BYTE uint1 unsigned_short _WORD word "
               "undefined2 ushort uint16 WORD wchar_t wchar16 uint2 unsigned_int unsigned _DWORD dword undefined4 uint uint32 DWORD "
               "ULONG unsigned_long ulong uint4 unsigned___int64 _QWORD qword undefined8 ulonglong uint64 size_t SIZE_T ULONG_PTR "
               "unsigned_long_long uintptr_t uint3 uint5 uint6 uint7 undefined3 undefined5 undefined6 undefined7".split())
for bits in (8, 16, 32, 64):
    INT_W[f"int{bits}_t"] = INT_W[f"uint{bits}_t"] = bits // 8
    UNSIGNED.add(f"uint{bits}_t")
UNKNOWN_SIGN = set("_BYTE _WORD _DWORD _QWORD undefined undefined1 undefined2 undefined3 undefined4 undefined5 undefined6 "
                   "undefined7 undefined8 byte word dword qword".split())
FLOAT_W = {"float": 4, "double": 8, "float10": 8, "long_double": 8, "_OWORD": 16, "__m128": 16, "__m128d": 16}
QUALS = {"const", "volatile", "struct", "union", "enum", "__fastcall", "__cdecl", "__stdcall", "__thiscall", "__noreturn",
         "__usercall", "__userpurge", "__spoils", "static", "inline", "__int64", "signed", "unsigned", "register", "__ptr64",
         "__restrict", "__unaligned", "__hidden", "__return_ptr", "__struct_ptr", "__array_ptr", "far", "near"}
MACRO_CALL = re.compile(r"^(S?(LO|HI)(BYTE|WORD|DWORD)|S?BYTE\d+|S?WORD\d+|S?DWORD\d+|__S?PAIR\d+__|COERCE_\w+|__RO[LR]\d?__|"
                        r"__[CO]F\w+__|__SET[PS]__|CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+|S?CARRY\d|SBORROW\d|POPCOUNT|LZCOUNT|"
                        r"JUMPOUT|_mm\w*|__builtin\w*|_bit\w+|__readgs\w*|__readfs\w*|va_start|va_end|va_arg|va_copy|sizeof|"
                        r"TBG_PART|ABS|SQRT|ROUND|TRUNC|FLOOR|CEIL|NAN|halt_\w+|qmemcpy|__debugbreak|__fastfail|_InterlockedC?\w*|"
                        r"__umulh|__mulh|_umul128|_mul128|__shift\w+|_rot\w+|_byteswap\w+|__lzcnt\w*|__popcnt\w*|_BitScan\w+|"
                        r"abs\d+|__halt|__rdtsc|__cpuid\w*|_xgetbv|__isunordered|__isnan\w*|isnan|__ll_\w+|__ull_\w+)$")
KEYWORDS = {"if", "while", "for", "switch", "return", "do", "else", "case", "default", "goto", "break", "continue", "sizeof"}


def strip_comments(t):
    t = re.sub(r"/\*.*?\*/", " ", t, flags=re.S)
    return re.sub(r"//[^\n]*", "", t)


def split_top(s, sep=","):
    out, depth, cur, q = [], 0, [], None
    i = 0
    while i < len(s):
        c = s[i]
        if q:
            cur.append(c)
            if c == "\\" and i + 1 < len(s):
                cur.append(s[i + 1]); i += 2; continue
            if c == q:
                q = None
        elif c in "\"'":
            q = c; cur.append(c)
        elif c in "([{":
            depth += 1; cur.append(c)
        elif c in ")]}":
            depth -= 1; cur.append(c)
        elif c == sep and depth == 0:
            out.append("".join(cur)); cur = []
        else:
            cur.append(c)
        i += 1
    if "".join(cur).strip():
        out.append("".join(cur))
    return out


def classify(tstr):
    """'unsigned __int64 a2' -> {kind, size, signed} (signed None = the type does not say)."""
    t = re.sub(r"\[[^\]]*\]", "*", tstr)
    t = re.sub(r"\([^()]*\)\s*\(", "(*", t)
    if "*" in t or "(" in t or "&" in t:
        return {"kind": "ptr", "size": 8, "signed": False}
    words = [w for w in re.findall(r"[A-Za-z_]\w*", t)]
    if len(words) > 1:
        words = words[:-1] if not set(words[-1:]) <= set(INT_W) | set(FLOAT_W) | QUALS else words
    base = [w for w in words if w not in QUALS or w in ("__int64", "signed", "unsigned")]
    key = "_".join(base).replace("signed_", "") if base else ""
    if "unsigned" in base:
        key = "unsigned_" + "_".join(w for w in base if w not in ("unsigned", "signed")) if len(base) > 1 else "unsigned"
    if key in ("long_long", "signed_long_long"):
        key = "long_long"
    for k in (key, key.replace("unsigned_", "unsigned___") if key.startswith("unsigned_") else key):
        if k in FLOAT_W:
            return {"kind": "float", "size": FLOAT_W[k], "signed": True}
    if key in INT_W or key == "unsigned___int64" or key == "unsigned_long_long":
        w = INT_W.get(key, 8)
        sg = None if key in UNKNOWN_SIGN else key not in UNSIGNED and not key.startswith("unsigned")
        return {"kind": "int", "size": w, "signed": sg}
    if key in ("void", "VOID"):
        return {"kind": "void", "size": 0, "signed": None}
    if key == "code":
        return {"kind": "void", "size": 0, "signed": None}
    return {"kind": "other", "size": 0, "signed": None}


def parse_proto(text):
    """(return type text, [param type texts], variadic) from the function's first declaration line."""
    t = strip_comments(text)
    head = t[:t.find("{")] if "{" in t else t.split("\n")[0]
    head = " ".join(head.split())
    depth, k = 0, len(head) - 1
    while k >= 0 and head[k] != ")":
        k -= 1
    end = k
    while k >= 0:
        depth += head[k] == ")"
        depth -= head[k] == "("
        if head[k] == "(" and depth == 0:
            break
        k -= 1
    if k < 0:
        return None
    inner = head[k + 1:end].strip()
    m = re.search(r"((?:[\w~$]|operator\s*(?:\(\)|[^\w\s(]+)|<[^()]*?>|::)+)\s*$", head[max(0, k - 400):k])
    ret = head[:m.start()] if m else head[:k]
    ps = [p.strip() for p in split_top(inner)] if inner and inner != "void" else []
    variadic = bool(ps) and ps[-1] == "..."
    return ret.strip(), [p for p in ps if p != "..."], variadic


def sig_metrics(text, sig):
    p = parse_proto(text)
    if p is None:
        return {}
    ret, params, _ = p
    out = {}
    tp = sig["params"]
    out["sig_nparams"] = len(params) == len(tp)
    rc = classify(ret)
    tr = sig["ret"]
    out["sig_void"] = (rc["kind"] == "void") == (tr["kind"] == "void")
    if tr["kind"] != "void":
        cls_ok = rc["kind"] == tr["kind"] and (rc["size"] == tr["size"] or tr["kind"] == "ptr")
        out["sig_ret_class"] = cls_ok
        if tr["kind"] == "int":
            out["sig_ret_sign"] = cls_ok and rc["signed"] == tr["signed"]
    if tp:
        n = len(tp)
        c = w = s = 0
        si = 0
        for i, t in enumerate(tp):
            if i >= len(params):
                continue
            x = classify(params[i])
            if x["kind"] == t["kind"]:
                c += 1
                if x["size"] == t["size"] or t["kind"] == "ptr":
                    w += 1
                    if t["kind"] == "int":
                        s += x["signed"] == t["signed"]
            if t["kind"] == "int":
                si += 1
        out["sig_param_class"] = c / n
        out["sig_param_width"] = w / n
        if si:
            out["sig_param_sign"] = s / si
    return out


CALL_RE = re.compile(r"([A-Za-z_][\w$]*(?:::~?[A-Za-z_]\w*)*)\s*\(")


def calls_in(body, exprs=None):
    """[(name or None for an indirect call, nargs)] for every call expression in the body; `exprs` (a list)
    receives the callee expression of each indirect call, in order."""
    out = []
    code = re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', body)
    i = 0
    n = len(code)
    while i < n:
        c = code[i]
        if c == "(":
            j, depth = i, 0
            while j < n:
                depth += code[j] == "("
                depth -= code[j] == ")"
                if depth == 0:
                    break
                j += 1
            m = re.search(r"([A-Za-z_][\w$]*(?:::~?[A-Za-z_]\w*)*)\s*$", code[:i])
            prev = code[:i].rstrip()
            args = code[i + 1:j]
            if m and m.group(1) not in KEYWORDS:
                out.append((m.group(1), len(split_top(args)) if args.strip() and args.strip() != "void" else 0))
            elif prev.endswith(")"):
                # `(*(code **)(p + 8))(args)` / `(*v4)(a, b)`: an indirect call when the callee is a deref or a variable
                k, depth = len(prev) - 1, 0
                while k >= 0:
                    depth += prev[k] == ")"
                    depth -= prev[k] == "("
                    if depth == 0:
                        break
                    k -= 1
                callee = prev[k:]
                if re.match(r"\(\s*\*", callee) and not re.match(r"\(\s*\*+\s*\)", callee):
                    out.append((None, len(split_top(args)) if args.strip() else 0))
                    if exprs is not None:
                        exprs.append(callee)
        i += 1
    return out


SLOT_ADD = re.compile(r"[+]\s*(0x[0-9A-Fa-f]+|\d+)(?:u?i64|[uU]?[lL]{0,2})\b")


def slot_candidates(expr, truth):
    """Byte offsets an indirect call's callee expression reads its target from: `(*(T **)(*(Q *)p + 16))` -> {16},
    `(*p->writer)` -> the offsets of the fields named `writer`, `(**(code **)p)` -> {0}."""
    out = {int(m.group(1), 0) for m in SLOT_ADD.finditer(expr)}
    names = {}
    for lay in truth["structs"].values():
        for off, _, nm in lay:
            names.setdefault(nm.split(".")[-1], set()).add(off)
    for f in re.findall(r"(?:->|\.)\s*([A-Za-z_]\w*)", expr):
        out |= names.get(f, set())
        m = NAMED_OFF_SLOT.match(f)
        if m:
            out.add(int(m.group(1), 16))
    if not out and re.search(r"\*\*", expr):
        out.add(0)
    return out


NAMED_OFF_SLOT = re.compile(r"(?:field|f|unk|off|gap|_0x|offset|anon|member)_?(?:0x)?([0-9A-Fa-f]+)$")

IGNORE_CALLEES = {"__security_check_cookie", "__report_rangecheckfailure", "__GSHandlerCheck", "__chkstk", "_RTC_CheckStackVars",
                  "__security_init_cookie", "_alloca_probe", "__C_specific_handler"}


def key(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower().lstrip("_"))


def call_metrics(body, truth, resolve):
    out = {}
    iexprs = []
    calls = calls_in(body, iexprs)
    tcalls = [c for c in truth["calls"] if c["callee"] not in IGNORE_CALLEES]
    tnames = {}
    want = set()
    for c in tcalls:
        want.add(c["target"])
        if c["callee"]:
            tnames[key(c["callee"].split("::")[-1])] = c["target"]
    for imp in truth["imports"]:
        want.add(key(imp["name"]))
        tnames[key(imp["name"])] = key(imp["name"])
    nargs = {c["target"]: c["nargs"] for c in tcalls if c["nargs"] is not None and c["corpus"]}
    got, sites, ok = set(), 0, 0
    icalls = []
    for name, n in calls:
        if name is None:
            icalls.append(n)
            continue
        if MACRO_CALL.match(name) or name in IGNORE_CALLEES:
            continue
        r = resolve(name)
        ident = r if r is not None and r in want else tnames.get(key(name.split("::")[-1]), r)
        if ident is None:
            continue          # not a function the engine names (a helper we do not know): no credit, no blame
        got.add(ident)
        if ident in nargs:
            sites += 1
            ok += n == nargs[ident]
    if want:
        out["callee_recall"] = len(got & want) / len(want)
    if got:
        out["callee_precision"] = len(got & want) / len(got)
    if sites:
        out["call_args"] = ok / sites
    ts = [c["slot"] for c in truth["icalls"] if c.get("slot") is not None]
    if ts:   # indirect calls through a table / vtable: the right slot (byte offset) is read, each printed call matched once
        pool, hit = [slot_candidates(e, truth) for e in iexprs], 0
        for sl in ts:
            for k, cand in enumerate(pool):
                if sl in cand:
                    del pool[k]
                    hit += 1
                    break
        out["vcall_slot"] = hit / len(ts)
    ti = [c["nargs"] for c in truth["icalls"] if c["nargs"] is not None]
    if ti:
        pool, hit = list(icalls), 0
        for n in ti:
            if n in pool:
                pool.remove(n)
                hit += 1
        out["icall_args"] = hit / len(ti)
    return out


TYPE_SIZE = {"_BYTE": 1, "char": 1, "uchar": 1, "byte": 1, "undefined1": 1, "bool": 1, "_WORD": 2, "short": 2, "ushort": 2,
             "undefined2": 2, "_DWORD": 4, "int": 4, "uint": 4, "undefined4": 4, "float": 4, "unsigned int": 4, "__int16": 2,
             "_QWORD": 8, "__int64": 8, "unsigned __int64": 8, "undefined8": 8, "longlong": 8, "ulonglong": 8, "double": 8,
             "_OWORD": 16, "__int8": 1, "unsigned __int8": 1, "unsigned __int16": 2, "__int32": 4, "unsigned __int32": 4}
RAW1 = re.compile(r"\*\s*\(\s*(?:const\s+|volatile\s+)*([A-Za-z_][\w ]*?)\s*\*+\s*\)\s*\(\s*[\w.\->\[\]]+\s*([+-])\s*(0x[0-9A-Fa-f]+|\d+)[uLlU]*\s*\)")
RAW2 = re.compile(r"\*\s*\(\s*\(\s*(?:const\s+|volatile\s+)*([A-Za-z_][\w ]*?)\s*\*+\s*\)\s*[\w.\->\[\]]+\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uLlU]*\s*\)")
FIELD = re.compile(r"(?:->|(?<=[\w\]\)])\.)\s*([A-Za-z_]\w*)")
NAMED_OFF = re.compile(r"(?:field|f|unk|off|gap|_0x|offset|anon|member)_?(?:0x)?([0-9A-Fa-f]+)$")


def type_metrics(body, truth):
    out = {}
    offs = {o for lay in truth["structs"].values() for o, _, _ in lay}
    fields = [f for f in FIELD.findall(body) if not re.match(r"_\d+_\d+_$", f)]
    raw = [(m.group(1), m.group(2), m.group(3)) for m in RAW1.finditer(body)]
    raw2 = [(m.group(1), "+", m.group(2), True) for m in RAW2.finditer(body)]
    nraw = len(raw) + len(raw2)
    if fields or nraw:
        out["field_rate"] = len(fields) / (len(fields) + nraw)
    if offs:
        cand = []
        for t, sign, n in raw:
            if sign == "+":
                cand.append(int(n, 0))
        for t, _, n, _ in raw2:
            cand.append(int(n, 0) * TYPE_SIZE.get(t.strip(), 8))
        for f in fields:
            m = NAMED_OFF.match(f)
            if m:
                try:
                    cand.append(int(m.group(1), 16))
                except ValueError:
                    pass
        if cand:
            out["offset_ok"] = sum(c in offs for c in cand) / len(cand)
    return out


CAST = re.compile(r"\(\s*(?:const\s+|volatile\s+|struct\s+|unsigned\s+|signed\s+)*[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)?\s*\**\s*\)\s*(?=[\w(*&\"'-])")
TYPE_WORDS = set(INT_W) | set(FLOAT_W) | {"void", "code", "_UNKNOWN", "_OWORD", "__m128", "__m128i", "__m128d", "signed", "unsigned"}


def readability(body, src):
    out = {}
    code = re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', strip_comments(body))
    out["gotos"] = len(re.findall(r"\bgoto\b", code))
    out["labels"] = len(re.findall(r"^\s*[A-Za-z_]\w*:(?!:)", code, re.M)) - len(re.findall(r"^\s*default\s*:", code, re.M))
    casts = 0
    for m in CAST.finditer(code):
        inner = m.group(0).strip("() \t").split("(")[0]
        words = re.findall(r"[A-Za-z_]\w*", inner)
        if "*" in m.group(0) or (words and words[-1] in TYPE_WORDS) or (words and words[0] in TYPE_WORDS):
            casts += 1
    out["casts"] = casts
    out["raw_derefs"] = len(re.findall(r"\*\s*\(\s*\(?\s*(?:const\s+)?[A-Za-z_][\w ]*\*+\s*\)", code))
    first = code.find("{")
    decl = 0
    for line in code[first + 1:].splitlines():
        s = line.strip()
        if not s:
            continue
        if re.match(r"^(?:const\s+|struct\s+|unsigned\s+|signed\s+)*[A-Za-z_][\w]*(?:\s+[A-Za-z_]\w*)?[\s*]+[A-Za-z_]\w*(?:\[[^\]]*\])*(?:\s*=[^;]*)?;$", s) \
                and not re.match(r"^(return|goto|break|continue)\b", s):
            decl += 1
        else:
            break
    out["vars"] = decl
    depth = mx = 0
    for c in code[first:]:
        depth += c == "{"
        depth -= c == "}"
        mx = max(mx, depth)
    out["max_depth"] = max(0, mx - 1)
    out["while1"] = len(re.findall(r"\bwhile\s*\(\s*(?:1|true|TRUE)\s*\)|\bfor\s*\(\s*;\s*;\s*\)", code))
    lines = [l for l in code[first:].splitlines() if l.strip() and l.strip() not in ("{", "}", "};")]
    out["lines"] = len(lines)
    if src and src.get("lines"):
        out["line_ratio"] = len(lines) / src["lines"]
        loops = len(re.findall(r"\b(?:while|for)\s*\(", code)) - len(re.findall(r"}\s*while\s*\(", code)) + len(re.findall(r"\bdo\b", code))
        out["loops_ok"] = (loops > 0) == (src["loops"] > 0)
        out["switch_ok"] = (len(re.findall(r"\bswitch\s*\(", code)) > 0) == (src["switches"] > 0)
    return out


def unescape(s):
    try:
        return bytes(s, "latin-1", "backslashreplace").decode("unicode_escape", "replace")
    except Exception:
        return s


def const_metrics(body, src):
    out = {}
    if not src:
        return out
    code = strip_comments(body)
    lits = [unescape(m.group(1)) for m in re.finditer(r'L?"((?:[^"\\\n]|\\.)*)"', code)]
    nums = set()
    fl = []
    for m in re.finditer(r"(?<![\w.])(0[xX][0-9A-Fa-f]+|\d+\.\d*(?:[eE][-+]?\d+)?|\d+[eE][-+]?\d+|\.\d+(?:[eE][-+]?\d+)?|\d+)"
                         r"(?:[uUlLfFi]|i64|ui64)*(?![\w.])", re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', code)):
        t = m.group(1)
        if re.match(r"0[xX]", t):
            nums.add(int(t, 16))
        elif re.search(r"[.eE]", t):
            fl.append(float(t))
        else:
            nums.add(int(t))
    for m in re.finditer(r"'(\\.|[^'\\])'", code):
        nums.add(ord(unescape(m.group(1))[:1] or "\0"))
    if src.get("consts"):
        hit = 0
        for c in src["consts"]:
            if isinstance(c, float):
                hit += any(abs(f - c) <= 1e-5 * max(1.0, abs(c)) for f in fl)
            else:
                alts = {c, c & 0xFFFFFFFF, c & 0xFFFFFFFFFFFFFFFF, (1 << 32) - c, (1 << 64) - c}
                hit += bool(alts & nums)
        out["const_recall"] = hit / len(src["consts"])
    if src.get("strings"):
        out["string_recall"] = sum(any(s == l or (s and s in l) for l in lits) for s in src["strings"]) / len(src["strings"])
    return out


def score_function(text, truth, resolve):
    t = strip_comments(text)
    body = t[t.find("{"):] if "{" in t else t
    out = {}
    out.update(sig_metrics(text, truth["sig"]))
    out.update(call_metrics(body, truth, resolve))
    out.update(type_metrics(body, truth))
    out.update(readability(text, truth.get("src")))
    out.update(const_metrics(text, truth.get("src")))
    return out
