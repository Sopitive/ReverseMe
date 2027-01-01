//! One disassembly row as monospace text plus coloured segments: the same string is painted, selected and copied.
use super::disasm::{Insn, Item};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seg {
    Addr,
    Bytes,
    Mnem,
    MnemCall,
    MnemBranch,
    MnemRet,
    Reg,
    Num,
    Keyword,
    Punct,
    Text,
    Comment,
    Label,
}

#[derive(Clone, Debug)]
pub struct Row {
    pub text: String,
    /// (first column, length in chars, kind)
    pub segs: Vec<(usize, usize, Seg)>,
    /// Column span of the operand that is a branch / call target, when clickable.
    pub target: Option<(usize, usize)>,
}

const REGS: &[&str] = &["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "ax", "bx", "cx", "dx", "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl", "rip"];

pub fn is_reg(w: &str) -> bool {
    REGS.contains(&w) || (w.starts_with('r') && w.len() > 1 && w[1..].trim_end_matches(|c| matches!(c, 'd' | 'w' | 'b')).chars().all(|c| c.is_ascii_digit())) || w.starts_with("xmm") || w.starts_with("ymm")
}

fn seg_of_word(w: &str) -> Seg {
    if w.starts_with("0x") || w.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        Seg::Num
    } else if is_reg(w) {
        Seg::Reg
    } else if matches!(w, "ptr" | "byte" | "word" | "dword" | "qword" | "xmmword" | "ymmword" | "tbyte") {
        Seg::Keyword
    } else {
        Seg::Text
    }
}

/// Split operand text into coloured pieces at column `col0`.
pub fn operand_segs(ops: &str, col0: usize) -> Vec<(usize, usize, Seg)> {
    let mut out = vec![];
    let (mut cur, mut start) = (String::new(), 0usize);
    let mut col = col0;
    for ch in ops.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if cur.is_empty() {
                start = col;
            }
            cur.push(ch);
        } else {
            if !cur.is_empty() {
                out.push((start, cur.chars().count(), seg_of_word(&cur)));
                cur.clear();
            }
            out.push((col, 1, Seg::Punct));
        }
        col += 1;
    }
    if !cur.is_empty() {
        out.push((start, cur.chars().count(), seg_of_word(&cur)));
    }
    out
}

/// Width of the bytes column when shown (24 chars fit eight bytes).
pub const BYTES_W: usize = 24;

/// The row of an item. `name` = the `; name+0x..` comment for a branch / call target; `incoming` = jumps to a label.
pub fn row(item: &Item, bytes_on: bool, name: Option<&str>, incoming: usize, image_base: u64) -> Row {
    match item {
        Item::Label(n, _) => {
            let text = if incoming > 0 { format!("{}:    ; {} jump(s) here", n, incoming) } else { format!("{}:", n) };
            let l = n.chars().count() + 1;
            let mut segs = vec![(0, l, Seg::Label)];
            if text.chars().count() > l {
                segs.push((l, text.chars().count() - l, Seg::Comment));
            }
            Row { text, segs, target: None }
        }
        Item::Insn(x) => insn_row(x, bytes_on, name, image_base),
        Item::Head(_) => {
            let n = name.unwrap_or("").to_string();
            let text = format!("; ---- {n} ----");
            let (a, l) = (7, n.chars().count());
            Row { segs: vec![(0, a, Seg::Comment), (a, l, Seg::Label), (a + l, 5, Seg::Comment)], text, target: None }
        }
        Item::Gap { rva, len, text } => {
            let t = if *len == 0 { format!("; {text}") } else { format!("{:0w$X} ; {text}", image_base.wrapping_add(*rva), w = addr_width(image_base)) };
            let a = if *len == 0 { 0 } else { addr_width(image_base) + 1 };
            let mut segs = vec![(a, t.chars().count() - a, Seg::Comment)];
            if a > 0 { segs.push((0, a - 1, Seg::Addr)); }
            Row { text: t, segs, target: None }
        }
    }
}

/// Hex digits of the address column: 8 for a 32-bit image, enough for the highest address of a 64-bit one.
pub fn addr_width(image_base: u64) -> usize {
    let hi = image_base.saturating_add(0x7FFF_FFFF);
    (64 - hi.leading_zeros() as usize).div_ceil(4).max(8)
}

fn insn_row(x: &Insn, bytes_on: bool, name: Option<&str>, image_base: u64) -> Row {
    // the whole address, as IDA / Ghidra print it: a 64-bit image (base 0x180000000) needs 9+ digits, and the low 32 bits
    // alone (`800012F0` for 0x1800012F0) named an address that does not exist
    let va = image_base.wrapping_add(x.rva);
    let aw = addr_width(image_base);
    let mut text = format!("{:0w$X}", va, w = aw);
    let mut segs = vec![(0, aw, Seg::Addr)];
    text.push(' ');
    if bytes_on {
        let b = format!("{:<w$}", x.bytes, w = BYTES_W);
        segs.push((aw + 1, b.trim_end().chars().count(), Seg::Bytes));
        text.push_str(&b);
    }
    let mc = text.chars().count();
    let kind = if x.is_call { Seg::MnemCall } else if x.is_branch { Seg::MnemBranch } else if x.is_ret { Seg::MnemRet } else { Seg::Mnem };
    let mw = x.mnem.chars().count().max(6);
    text.push_str(&format!("{:<w$} ", x.mnem, w = mw));
    segs.push((mc, x.mnem.chars().count(), kind));
    let oc = text.chars().count();
    text.push_str(&x.ops);
    let mut target = None;
    for s in operand_segs(&x.ops, oc) {
        if x.target_va.is_some() && s.2 == Seg::Num && x.ops[..].chars().skip(s.0 - oc).take(2).collect::<String>() == "0x" {
            target = Some((s.0, s.1));
        }
        segs.push(s);
    }
    if let Some(n) = name {
        let c = text.chars().count() + 2;
        text.push_str(&format!("  ; {}", n));
        segs.push((c, n.chars().count() + 2, Seg::Comment));
    }
    Row { text, segs, target }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn() -> Insn {
        Insn { off: 0, rva: 0x1170, bytes: "48 89 5c 24 08".into(), mnem: "mov".into(), ops: "qword ptr [rsp + 8], rbx".into(), ..Default::default() }
    }

    #[test]
    fn row_text_matches_segments() {
        let r = row(&Item::Insn(insn()), true, None, 0, 0x180000000);
        assert!(r.text.starts_with("180001170 48 89 5c 24 08"));
        assert_eq!(r.text.chars().count(), 10 + 24 + 7 + "qword ptr [rsp + 8], rbx".chars().count());
        let col = |s: &str| r.text.find(s).unwrap();
        let seg_at = |c: usize| r.segs.iter().find(|s| c >= s.0 && c < s.0 + s.1).map(|s| s.2);
        assert_eq!(seg_at(col("mov")), Some(Seg::Mnem));
        assert_eq!(seg_at(col("rsp")), Some(Seg::Reg));
        assert_eq!(seg_at(col("8]")), Some(Seg::Num));
        assert_eq!(seg_at(col("qword")), Some(Seg::Keyword));
    }

    #[test]
    fn bytes_column_can_be_hidden_and_calls_have_a_target_span() {
        let mut c = insn();
        c.mnem = "call".into();
        c.ops = "0x180001a30".into();
        c.is_call = true;
        c.target_va = Some(0x180001a30);
        let r = row(&Item::Insn(c), false, Some("sub_1A30"), 0, 0x180000000);
        assert_eq!(r.text, "180001170 call   0x180001a30  ; sub_1A30");
        let (c0, n) = r.target.unwrap();
        assert_eq!(&r.text[c0..c0 + n], "0x180001a30");
    }

    #[test]
    fn address_column_fits_the_image() {
        assert_eq!(addr_width(0x400000), 8);
        assert_eq!(addr_width(0x180000000), 9);
        assert_eq!(addr_width(0x140000000), 9);
        assert_eq!(addr_width(0x7FF7_0000_0000), 12);
        let r = row(&Item::Insn(insn()), false, None, 0, 0x400000);
        assert!(r.text.starts_with("00401170 mov"));
    }

    #[test]
    fn labels_show_incoming_jumps() {
        let r = row(&Item::Label("loc_1176".into(), 0x1176), true, None, 2, 0);
        assert_eq!(r.text, "loc_1176:    ; 2 jump(s) here");
    }
}
