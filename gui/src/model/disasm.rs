//! Parser for `func <m> <fn> --raw` annotated disassembly.
use crate::util::parse_num;

#[derive(Clone, Debug, Default)]
pub struct Insn {
    pub off: u64,
    pub rva: u64,
    pub bytes: String,
    pub mnem: String,
    pub ops: String,
    /// Absolute VA this instruction branches/calls to (direct only).
    pub target_va: Option<u64>,
    pub is_branch: bool,
    pub is_call: bool,
    pub is_ret: bool,
    /// Index into `Disasm::items` of the local branch destination.
    pub local_to: Option<usize>,
}

#[derive(Clone, Debug)]
pub enum Item {
    Label(String, u64),
    Insn(Insn),
}

#[derive(Clone, Debug, Default)]
pub struct Disasm {
    pub header: Vec<String>,
    pub signature: String,
    pub items: Vec<Item>,
    pub start_rva: u64,
    pub size: u64,
    /// Instruction RVA -> index in `items`.
    pub by_rva: std::collections::HashMap<u64, usize>,
}

impl Disasm {
    pub fn insns(&self) -> impl Iterator<Item = &Insn> {
        self.items.iter().filter_map(|i| if let Item::Insn(x) = i { Some(x) } else { None })
    }
    #[allow(dead_code)]
    pub fn item_at_rva(&self, rva: u64) -> Option<usize> {
        self.by_rva.get(&rva).copied()
    }
    /// The instruction at or just before this RVA (an address inside an instruction).
    pub fn item_covering(&self, rva: u64) -> Option<usize> {
        self.by_rva.get(&rva).copied().or_else(|| self.items.iter().enumerate().filter_map(|(i, it)| if let Item::Insn(x) = it { (x.rva <= rva).then_some((x.rva, i)) } else { None }).max().map(|x| x.1))
    }
}

fn is_byte_tok(t: &str) -> bool {
    t == ".." || (t.len() == 2 && t.chars().all(|c| c.is_ascii_hexdigit()))
}

pub(super) fn arm_branch(m: &str) -> bool {
    matches!(m, "b" | "br" | "bx" | "b.w" | "cbz" | "cbnz" | "tbz" | "tbnz")
        || m.starts_with("b.")
        || matches!(m.trim_end_matches(".w"), "beq" | "bne" | "bhs" | "blo" | "bmi" | "bpl" | "bvs" | "bvc" | "bhi" | "bls" | "bge" | "blt" | "bgt" | "ble")
}

fn parse_insn(line: &str, start: u64, base: u64) -> Option<Insn> {
    let rest = line.trim_start().strip_prefix("+0x")?;
    let (offs, mut rest) = rest.split_once(' ')?;
    let off = u64::from_str_radix(offs, 16).ok()?;
    let mut bytes = vec![];
    loop {
        rest = rest.trim_start();
        let (tok, tail) = rest.split_once(' ').unwrap_or((rest, ""));
        if is_byte_tok(tok) && !tail.is_empty() {
            bytes.push(tok);
            rest = tail;
        } else {
            break;
        }
    }
    let text = rest.trim();
    let (mnem, ops) = text.split_once(' ').unwrap_or((text, ""));
    let m = mnem.to_ascii_lowercase();
    let is_call = matches!(m.as_str(), "call" | "bl" | "blr" | "blx");
    let operand = ops.split(';').next().unwrap_or("").trim();
    let is_ret = m.starts_with("ret") || (m == "bx" && operand == "lr");
    let is_branch = !is_ret && (m.starts_with('j') || m.starts_with("loop") || arm_branch(&m));
    let target_va = if is_call || is_branch {
        parse_num(operand.rsplit(',').next().unwrap_or("").trim().trim_start_matches('#')).filter(|v| *v >= base)
    } else { None };
    Some(Insn {
        off,
        rva: start + off,
        bytes: bytes.join(" "),
        mnem: mnem.to_string(),
        ops: ops.trim().to_string(),
        target_va,
        is_branch,
        is_call,
        is_ret,
        local_to: None,
    })
}

// PowerPC line: "0x82590008  4E800020  blr" or with a trailing "   ; comment". The middle token is the
// 32-bit instruction word (big-endian), expanded to the 4 file bytes so the byte column matches x64.
fn parse_insn_ppc(line: &str, start_rva: u64, base: u64) -> Option<Insn> {
    let s = line.trim_start();
    let (va_tok, rest) = s.split_once(' ')?;
    let va = u64::from_str_radix(va_tok.strip_prefix("0x")?, 16).ok()?;
    let rest = rest.trim_start();
    let (word_tok, rest) = rest.split_once(' ')?;
    // the word column is exactly 8 hex digits; anything else is not a PPC instruction line
    if word_tok.len() != 8 || !word_tok.chars().all(|c| c.is_ascii_hexdigit()) { return None; }
    let word = u32::from_str_radix(word_tok, 16).ok()?;
    let bytes = format!("{:02X} {:02X} {:02X} {:02X}", word >> 24, (word >> 16) & 0xFF, (word >> 8) & 0xFF, word & 0xFF);
    let mut text = rest.trim();
    // a trailing "   ; ..." is a comment, not part of the instruction
    if let Some(c) = text.find("  ; ") { text = text[..c].trim_end(); }
    let (mnem, ops) = text.split_once(' ').unwrap_or((text, ""));
    let ops = ops.trim();
    let m = mnem.to_ascii_lowercase();
    let is_ret = m == "blr" || m == "blrl";
    let is_call = m == "bl" || m == "bla" || m == "bctrl" || m == "blrl";
    let is_branch = !is_ret && !is_call && m.starts_with('b');
    // branch targets render as a symbol; a `loc_XXXXXXXX` carries its VA, which wires the local jump arrow
    let target_va = ops.strip_prefix("loc_").and_then(|h| u64::from_str_radix(h.get(..8).unwrap_or(h), 16).ok());
    let rva = va.wrapping_sub(base);
    Some(Insn {
        off: rva.wrapping_sub(start_rva),
        rva,
        bytes,
        mnem: mnem.to_string(),
        ops: ops.to_string(),
        target_va,
        is_branch,
        is_call,
        is_ret,
        local_to: None,
    })
}

pub fn parse(text: &str, start_rva: u64, size: u64, base: u64) -> Disasm {
    let mut d = Disasm { start_rva, size, ..Default::default() };
    for line in text.lines() {
        let t = line.trim_end();
        if t.starts_with("//") {
            d.header.push(t.to_string());
        } else if t.starts_with("loc_") {
            let name = t.split(':').next().unwrap_or("").to_string();
            // x64 annotates the label with `// +0xNN` (offset from the function start); PowerPC names it
            // loc_<VA> with the absolute VA baked into the name, so fall back to VA - base there.
            let rva = match t.split("+0x").nth(1).and_then(|h| u64::from_str_radix(h.trim(), 16).ok()) {
                Some(off) => start_rva + off,
                None => name.strip_prefix("loc_").and_then(|h| u64::from_str_radix(h, 16).ok()).map(|va| va.wrapping_sub(base)).unwrap_or(start_rva),
            };
            d.items.push(Item::Label(name, rva));
        } else if t.trim_start().starts_with("+0x") {
            if let Some(i) = parse_insn(t, start_rva, base) {
                d.items.push(Item::Insn(i));
            }
        } else if t.trim_start().starts_with("0x") {
            // PowerPC `func --raw` / `ppc dis`: "0x<VA>  <WORD>  <mnem ops>  ; comment" (absolute VA, one
            // 4-byte big-endian word, no `+0x` offset). x64 never starts a line this way.
            if let Some(i) = parse_insn_ppc(t, start_rva, base) {
                d.items.push(Item::Insn(i));
            }
        } else if d.signature.is_empty() && !t.is_empty() && t != "{" && t != "}" && d.items.is_empty() {
            d.signature = t.to_string();
        }
    }
    let rvas: Vec<(u64, usize)> = d.items.iter().enumerate().filter_map(|(i, it)| if let Item::Insn(x) = it { Some((x.rva, i)) } else { None }).collect();
    let labels: Vec<(u64, usize)> = d.items.iter().enumerate().filter_map(|(i, it)| if let Item::Label(_, r) = it { Some((*r, i)) } else { None }).collect();
    for it in d.items.iter_mut() {
        if let Item::Insn(x) = it {
            if let (true, Some(va)) = (x.is_branch, x.target_va) {
                let r = va.wrapping_sub(base);
                x.local_to = labels.iter().find(|(lr, _)| *lr == r).or_else(|| rvas.iter().find(|(ir, _)| *ir == r)).map(|(_, i)| *i);
            }
        }
    }
    d.by_rva = d.items.iter().enumerate().filter_map(|(i, it)| if let Item::Insn(x) = it { Some((x.rva, i)) } else { None }).collect();
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_arm_branches() {
        let d = parse("  +0x0  40 00 00 34  cbz w0, 0x100000108\n  +0x4  03 00 00 94  bl 0x100000110 ; _fn\n  +0x8  C0 03 5F D6  ret\n", 0x100, 12, 0x100000000);
        let v: Vec<_> = d.insns().collect();
        assert!(v[0].is_branch && v[0].local_to.is_some());
        assert!(v[1].is_call && v[1].target_va == Some(0x100000110));
        assert!(v[2].is_ret);
    }
    #[test]
    fn parses_branches() {
        let t = "// hdr\nint64_t f()\n{\n\nloc_1170:   // +0x0\n  +0x0000  49 83 f8 10             cmp r8, 0x10\n  +0x0004  72 3b                   jb 0x180001176\n\nloc_1176:   // +0x6\n  +0x0006  c3                      ret\n";
        let d = parse(t, 0x1170, 7, 0x180000000);
        assert_eq!(d.insns().count(), 3);
        let j = d.insns().nth(1).unwrap();
        assert_eq!(j.target_va, Some(0x180001176));
        assert!(j.local_to.is_some());
        assert_eq!(j.bytes, "72 3b");
        assert!(d.insns().nth(2).unwrap().is_ret);
    }
}
