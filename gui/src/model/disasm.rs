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
    /// A function starts here (model/nearby.rs).
    Head(u64),
    /// Bytes that are no instructions of a function; `len` 0: a remark without an address.
    Gap { rva: u64, len: u64, text: String },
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
    /// The rows of the function the view is for; around them are its neighbours, once they were scrolled to.
    pub own: std::ops::Range<usize>,
    /// The first and the last function in the list, and whether there is nothing to add before / after them.
    pub first: u64,
    pub last: u64,
    pub at_start: bool,
    pub at_end: bool,
    /// Jump arrows (from, to, lane) and the lanes the own function needs; jumps arriving at each row.
    pub arrows: Vec<(usize, usize, usize)>,
    pub lanes: usize,
    pub incoming: std::collections::HashMap<usize, usize>,
}

impl Disasm {
    /// The list with its jumps resolved. A jump counts as local inside one function only.
    pub fn from_items(items: Vec<Item>, base: u64) -> Disasm {
        let mut d = Disasm { own: 0..items.len(), items, ..Default::default() };
        let mut from = 0;
        while from < d.items.len() {
            let to = d.items[from + 1..].iter().position(|i| matches!(i, Item::Head(_))).map_or(d.items.len(), |n| from + 1 + n);
            let (mut labels, mut insns) = (std::collections::HashMap::new(), std::collections::HashMap::new());
            for (i, it) in d.items[from..to].iter().enumerate() {
                match it { Item::Label(_, r) => { labels.entry(*r).or_insert(from + i); } Item::Insn(x) => { insns.entry(x.rva).or_insert(from + i); } _ => {} }
            }
            let mut pairs = vec![];
            for i in from..to {
                if let Item::Insn(x) = &mut d.items[i] {
                    if let (true, Some(va)) = (x.is_branch, x.target_va) {
                        let r = va.wrapping_sub(base);
                        x.local_to = labels.get(&r).or_else(|| insns.get(&r)).copied();
                    }
                    if let Some(t) = x.local_to { pairs.push((i, t)); *d.incoming.entry(t).or_insert(0) += 1; }
                }
            }
            let (arrows, lanes) = lane_layout(&pairs);
            d.arrows.extend(arrows);
            d.lanes = d.lanes.max(lanes);
            from = to;
        }
        d.by_rva = d.items.iter().enumerate().filter_map(|(i, it)| if let Item::Insn(x) = it { Some((x.rva, i)) } else { None }).collect();
        d
    }
    /// Put `o`'s rows behind these.
    pub fn append(&mut self, o: &Disasm) {
        let k = self.items.len();
        self.items.extend(o.items.iter().cloned().map(|mut it| { if let Item::Insn(x) = &mut it { x.local_to = x.local_to.map(|t| t + k); } it }));
        self.by_rva.extend(o.by_rva.iter().map(|(r, i)| (*r, i + k)));
        self.arrows.extend(o.arrows.iter().map(|&(a, b, l)| (a + k, b + k, l)));
        self.incoming.extend(o.incoming.iter().map(|(i, n)| (i + k, *n)));
    }
    pub fn lanes_in(&self, r: std::ops::Range<usize>) -> usize {
        self.arrows.iter().filter(|a| r.contains(&a.0)).map(|a| a.2 + 1).max().unwrap_or(0).min(8)
    }
    /// An address in the function row `i` belongs to (none for the bytes between functions).
    pub fn rva_at(&self, i: usize) -> Option<u64> {
        match self.items.get(i)? { Item::Insn(x) => Some(x.rva), Item::Label(_, r) | Item::Head(r) => Some(*r), Item::Gap { .. } => None }
    }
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

/// Labels and instructions of a `--raw` listing, in the order they are printed.
pub fn parse_items(text: &str, start_rva: u64, base: u64) -> Vec<Item> {
    let mut items = vec![];
    for line in text.lines() {
        let t = line.trim_end();
        if t.starts_with("loc_") {
            let name = t.split(':').next().unwrap_or("").to_string();
            // x64 annotates the label with `// +0xNN` (offset from the function start); PowerPC names it
            // loc_<VA> with the absolute VA baked into the name, so fall back to VA - base there.
            let rva = match t.split("+0x").nth(1).and_then(|h| u64::from_str_radix(h.trim(), 16).ok()) {
                Some(off) => start_rva + off,
                None => name.strip_prefix("loc_").and_then(|h| u64::from_str_radix(h, 16).ok()).map(|va| va.wrapping_sub(base)).unwrap_or(start_rva),
            };
            items.push(Item::Label(name, rva));
        } else if t.trim_start().starts_with("+0x") {
            items.extend(parse_insn(t, start_rva, base).map(Item::Insn));
        } else if t.trim_start().starts_with("0x") {
            // PowerPC `func --raw` / `ppc dis`: "0x<VA>  <WORD>  <mnem ops>  ; comment" (absolute VA, one
            // 4-byte big-endian word, no `+0x` offset). x64 never starts a line this way.
            items.extend(parse_insn_ppc(t, start_rva, base).map(Item::Insn));
        }
    }
    items
}

pub fn parse(text: &str, start_rva: u64, size: u64, base: u64) -> Disasm {
    let mut d = Disasm::from_items(parse_items(text, start_rva, base), base);
    (d.start_rva, d.size, d.first, d.last) = (start_rva, size, start_rva, start_rva);
    for t in text.lines().map(|l| l.trim_end()) {
        if t.starts_with("loc_") || t.trim_start().starts_with("+0x") || t.trim_start().starts_with("0x") { break; }
        if t.starts_with("//") { d.header.push(t.to_string()); }
        else if d.signature.is_empty() && !t.is_empty() && t != "{" && t != "}" { d.signature = t.to_string(); }
    }
    d
}

/// A lane for each arrow, so that arrows which overlap do not lie on each other.
pub fn lane_layout(arrows_in: &[(usize, usize)]) -> (Vec<(usize, usize, usize)>, usize) {
    let mut arrows: Vec<(usize, usize)> = arrows_in.to_vec();
    arrows.sort_by_key(|&(a, b)| (a.max(b) - a.min(b), a));
    let mut placed: Vec<(usize, usize, usize)> = vec![];
    let mut nl = 0;
    for (a, b) in arrows {
        let (lo, hi) = (a.min(b), a.max(b));
        let mut lane = 0;
        while placed.iter().any(|&(pa, pb, pl)| pl == lane && lo <= pa.max(pb) && hi >= pa.min(pb)) {
            lane += 1;
        }
        nl = nl.max(lane + 1);
        placed.push((a, b, lane));
    }
    (placed, nl.min(8))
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
