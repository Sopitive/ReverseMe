"""asmparse: clang -S (AT&T, x86_64-pc-windows-msvc) -> functions of basic blocks + the data left over."""
import re

LABEL = re.compile(r"^([.A-Za-z_$@?][\w$.@?]*):\s*(#.*)?$")
JCC = {"ja", "jae", "jb", "jbe", "jc", "je", "jz", "jg", "jge", "jl", "jle", "jna", "jnae", "jnb", "jnbe", "jnc", "jne",
       "jng", "jnge", "jnl", "jnle", "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js"}
SHORT_ONLY = {"jecxz", "jrcxz", "loop", "loope", "loopne", "loopnz", "loopz", "jcxz"}
RETS = {"ret", "retq", "retw"}
STOPS = {"ud2", "int3", "hlt"}


class Block:
    def __init__(self):
        self.labels, self.items, self.term, self.target = [], [], "fall", None

    @property
    def terminal(self):
        return self.term in ("jmp", "ret", "stop")


class Func:
    def __init__(self, name):
        self.name, self.blocks, self.seh, self.refuse = name, [], [], []
        self.globl = True


def mnemonic(ins):
    t = ins.split(None, 1)
    return t[0].lower() if t else ""


def term_of(ins):
    m = mnemonic(ins)
    arg = ins.split(None, 1)[1].strip() if len(ins.split(None, 1)) > 1 else ""
    if m in RETS:
        return "ret", None
    if m in STOPS:
        return "stop", None
    if m in ("jmp", "jmpq"):
        return "jmp", (arg if not arg.startswith("*") else None)
    if m in JCC:
        return "jcc", arg
    if m in SHORT_ONLY:
        return "short", arg
    return None, None


def parse_func(name, body):
    f = Func(name)
    cur = Block()
    for raw in body:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = LABEL.match(s)
        if m:
            if cur.items:               # a label ends the previous block (which falls through into it)
                f.blocks.append(cur)
                cur = Block()
            cur.labels.append(m.group(1))
            continue
        if s.startswith("."):
            d = s.split()[0]
            if d.startswith(".seh_"):
                if d in ("seh_startepilogue", ".seh_startepilogue", ".seh_endepilogue"):
                    continue
                if d in (".seh_handler", ".seh_handlerdata", ".seh_pushframe", ".seh_startchained", ".seh_endchained"):
                    f.refuse.append(d[1:])
                cur.items.append(("seh", s))
            continue                     # .p2align and friends are dropped
        s = re.sub(r"\s+#.*$", "", s)
        t, tgt = term_of(s)
        if t == "short":
            f.refuse.append("short-only-branch:" + s.split()[0])
        cur.items.append(("ins", s))
        if t:
            cur.term = "stop" if t == "stop" else t if t != "short" else "jcc"
            cur.target = tgt
            f.blocks.append(cur)
            cur = Block()
    if cur.items or cur.labels:
        f.blocks.append(cur)
    for i, b in enumerate(f.blocks):
        if not b.labels:
            b.labels.append(".Lrm_%s_%d" % (re.sub(r"\W", "_", name), i))
    return f


def split_body(lines):
    """A function body can switch sections (LLVM puts a switch's jump table inside .seh_proc..endproc)."""
    body, data, in_text = [], [], True
    for ln in lines:
        s = ln.strip()
        if is_sec_switch(s):
            in_text = is_text_sec(ln)
            if not in_text:
                data.append(ln)
            continue
        (body if in_text else data).append(ln)
    return body, data


def is_text_sec(line):
    s = line.strip()
    if s == ".text":
        return True
    return s.startswith(".section") and re.match(r"\.section\s+\.text", s) is not None


def is_sec_switch(s):
    return s in (".text", ".data", ".bss") or s.startswith(".section")


def parse_asm(text):
    """-> (funcs, rest_lines). rest holds every non-text section line in order (rdata, data, bss, comm...)."""
    lines = text.splitlines()
    funcs, rest = [], []
    in_text, i, n = False, 0, len(lines)
    skip_dir = (".globl", ".p2align", ".def", ".scl", ".type", ".endef", ".addrsig", ".addrsig_sym", ".att_syntax",
                ".file", ".weak", ".linkonce")
    while i < n:
        s = lines[i].strip()
        if is_sec_switch(s):
            in_text = is_text_sec(lines[i])
            if not in_text:
                rest.append(lines[i])
            i += 1
            continue
        if in_text:
            m = re.match(r"\.seh_proc\s+(\S+)", s)
            if m:
                j = i + 1
                while j < n and not lines[j].strip().startswith(".seh_endproc"):
                    j += 1
                body, data = split_body(lines[i + 1:j])
                funcs.append(parse_func(m.group(1), body))
                rest.extend(data)
                i = j + 1
                continue
            i += 1
            continue
        if s.split()[:1] and s.split()[0] in skip_dir and not rest:
            i += 1
            continue
        if s.startswith("@feat.00") or s.startswith(".globl\t@feat") or s.startswith(".globl @feat"):
            i += 1
            continue
        rest.append(lines[i])
        i += 1
    return funcs, drop_debug(rest)


def drop_debug(rest):
    out, skip = [], False
    for ln in rest:
        s = ln.strip()
        if s.startswith(".section"):
            skip = bool(re.match(r'\.section\s+(\.debug|\.drectve|\.llvm_addrsig|\.xdata|\.pdata)', s))
        if not skip:
            out.append(ln)
    return out
