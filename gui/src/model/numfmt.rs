//! Number display formats (IDA H / _ / R / B): an override is keyed by (instruction rva, value) and applies to that
//! instruction's operand and to the same value on the C lines the instruction maps to. Stored by the CLI's `numfmt`
//! (`numfmts <m> --json` loads them). A value is matched through `canon`, so -1, 0xFFFFFFFF and
//! 0xFFFFFFFFFFFFFFFF are one value.
use crate::app::core::DecompDoc;
use crate::model::lex::{Kind, Line};
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Fmt { Hex, Dec, Signed, Char, Bin }

impl Fmt {
    pub fn key(self) -> &'static str { match self { Fmt::Hex => "hex", Fmt::Dec => "dec", Fmt::Signed => "signed", Fmt::Char => "char", Fmt::Bin => "bin" } }
    pub fn from_key(s: &str) -> Option<Fmt> { [Fmt::Hex, Fmt::Dec, Fmt::Signed, Fmt::Char, Fmt::Bin].into_iter().find(|f| f.key() == s) }
    pub fn label(self) -> &'static str { match self { Fmt::Hex => "Hexadecimal", Fmt::Dec => "Decimal", Fmt::Signed => "Signed decimal", Fmt::Char => "Character", Fmt::Bin => "Binary" } }
}

/// (rva, canon value) -> format.
pub type Formats = HashMap<(u64, u64), Fmt>;

/// One spelling of a 32-bit-or-smaller negative as the 64-bit value it is (0xFFFFFFFF -> 0xFFFFFFFFFFFFFFFF).
pub fn canon(v: u64) -> u64 {
    if (0x8000_0000..=0xFFFF_FFFF).contains(&v) { (v as u32 as i32) as i64 as u64 } else { v }
}

/// The value of a number token: C (`0x1F`, `31`, `10u`, `0x10LL`, `'A'`) or disassembly (`0x1f`, `31`, `1fh`).
pub fn value_of(tok: &str) -> Option<u64> {
    let t = tok.trim();
    if t.len() >= 3 && t.starts_with('\'') && t.ends_with('\'') {
        let inner = &t[1..t.len() - 1];
        let mut v: u64 = 0;
        for b in inner.bytes().take(8) { v = (v << 8) | b as u64; }
        return (!inner.is_empty()).then_some(v);
    }
    let t = t.trim_end_matches(|c| matches!(c, 'u' | 'U' | 'l' | 'L'));
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { return u64::from_str_radix(h, 16).ok(); }
    if let Some(b) = t.strip_prefix("0b") { return u64::from_str_radix(b, 2).ok(); }
    if let Some(h) = t.strip_suffix('h').filter(|h| h.chars().all(|c| c.is_ascii_hexdigit())) { return u64::from_str_radix(h, 16).ok(); }
    t.parse::<u64>().ok()
}

/// A value in a format. `wide`: the token was 64-bit (more than 8 hex digits or an LL suffix) -- signed reads it as i64.
pub fn format(v: u64, f: Fmt) -> String {
    match f {
        Fmt::Hex => format!("0x{:X}", v),
        Fmt::Dec => format!("{}", v),
        Fmt::Signed => {
            let c = canon(v);
            if c > 0xFFFF_FFFF || (c as i64) < 0 { format!("{}", c as i64) } else { format!("{}", c) }
        }
        Fmt::Bin => format!("0b{:b}", v),
        Fmt::Char => {
            let bytes: Vec<u8> = v.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
            if !bytes.is_empty() && bytes.iter().all(|b| (0x20..0x7F).contains(b) && *b != b'\'' && *b != b'\\') {
                format!("'{}'", String::from_utf8_lossy(&bytes))
            } else { format!("0x{:X}", v) }   // not printable: hex, as IDA does
        }
    }
}

pub fn parse(json: &str) -> Result<Formats, String> {
    let v: serde_json::Value = serde_json::from_str(json.trim()).map_err(|e| format!("numfmts: unexpected output ({e})"))?;
    let mut out = Formats::new();
    for r in v.get("formats").and_then(|x| x.as_array()).map(|a| a.as_slice()).unwrap_or(&[]) {
        let g = |k: &str| r.get(k).and_then(|x| x.as_str()).and_then(crate::util::parse_num);
        if let (Some(rva), Some(val), Some(f)) = (g("rva"), g("value"), r.get("fmt").and_then(|x| x.as_str()).and_then(Fmt::from_key)) {
            out.insert((rva, canon(val)), f);
        }
    }
    Ok(out)
}

/// The format for a value at any of these instructions.
pub fn lookup(fm: &Formats, rvas: &[u64], v: u64) -> Option<Fmt> {
    let c = canon(v);
    rvas.iter().find_map(|r| fm.get(&(*r, c)).copied())
}

/// Rewrite the number spans of a disassembly operand string for one instruction.
pub fn apply_ops(ops: &str, rva: u64, fm: &Formats) -> Option<String> {
    let mut out = String::new();
    let cs: Vec<char> = ops.chars().collect();
    let (mut i, mut changed) = (0, false);
    while i < cs.len() {
        let start_ok = i == 0 || !(cs[i - 1].is_ascii_alphanumeric() || cs[i - 1] == '_');
        if cs[i].is_ascii_digit() && start_ok {
            let mut j = i;
            while j < cs.len() && cs[j].is_ascii_alphanumeric() { j += 1; }
            let t: String = cs[i..j].iter().collect();
            if let Some(f) = value_of(&t).and_then(|v| lookup(fm, &[rva], v).map(|f| (v, f))) {
                out += &format(f.0, f.1);
                changed = true;
            } else { out += &t; }
            i = j;
        } else { out.push(cs[i]); i += 1; }
    }
    changed.then_some(out)
}

/// A copy of a decompiled document with the overrides applied to the C lines (via the line map). None: nothing to
/// change (keep the original).
pub fn apply_doc(doc: &DecompDoc, fm: &Formats) -> Option<DecompDoc> {
    let lm = doc.linemap.as_ref()?;
    if fm.is_empty() { return None; }
    let mut lines: Vec<Line> = doc.lines.clone();
    let mut changed = false;
    for (li, line) in lines.iter_mut().enumerate() {
        let Some(ml) = lm.lines.get(li) else { continue };
        if ml.insns.is_empty() { continue; }
        for t in line.toks.iter_mut().filter(|t| t.kind == Kind::Number) {
            if let Some(v) = value_of(&t.text) {
                if let Some(f) = lookup(fm, &ml.insns, v) {
                    let s = format(v, f);
                    if s != t.text { t.text = s; changed = true; }
                }
            }
        }
    }
    if !changed { return None; }
    let text = lines.iter().map(|l| format!("{}{}", " ".repeat(l.indent), l.toks.iter().map(|t| t.text.as_str()).collect::<String>())).collect::<Vec<_>>().join("\n");
    Some(DecompDoc::new(text, lines).with_linemap(doc.linemap.clone()))
}

/// The number token at (line, token) of a C document: its value and the instructions of that line.
pub fn c_target(doc: &DecompDoc, li: usize, ti: usize) -> Option<crate::app::numfmt::NumTarget> {
    let t = doc.lines.get(li)?.toks.get(ti)?;
    if t.kind != Kind::Number { return None; }
    let rvas = doc.linemap.as_ref()?.lines.get(li)?.insns.clone();
    if rvas.is_empty() { return None; }
    Some(crate::app::numfmt::NumTarget { rvas, value: value_of(&t.text)?, shown: t.text.clone() })
}

/// The number segment of a disassembly row at a column (operands only, never the address / bytes columns).
pub fn asm_target(row: &crate::model::asmrow::Row, rva: u64, col: usize) -> Option<crate::app::numfmt::NumTarget> {
    let &(c0, n, _) = row.segs.iter().find(|s| s.2 == crate::model::asmrow::Seg::Num && col >= s.0 && col < s.0 + s.1)?;
    let text: String = row.text.chars().skip(c0).take(n).collect();
    Some(crate::app::numfmt::NumTarget { rvas: vec![rva], value: value_of(&text)?, shown: text })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_and_formats() {
        assert_eq!(value_of("0x1F"), Some(31));
        assert_eq!(value_of("31u"), Some(31));
        assert_eq!(value_of("0x10LL"), Some(16));
        assert_eq!(value_of("1fh"), Some(31));
        assert_eq!(value_of("'AB'"), Some(0x4142));
        assert_eq!(canon(0xFFFF_FFFF), u64::MAX);
        assert_eq!(format(0xFFFF_FFFF, Fmt::Signed), "-1");
        assert_eq!(format(0x4142_4344, Fmt::Char), "'ABCD'");
        assert_eq!(format(0x01, Fmt::Char), "0x1");
        assert_eq!(format(10, Fmt::Bin), "0b1010");
        assert_eq!(format(255, Fmt::Hex), "0xFF");
    }

    #[test]
    fn operands() {
        let mut fm = Formats::new();
        fm.insert((0x10, 0x41), Fmt::Char);
        fm.insert((0x10, canon(0xFFFFFFFF)), Fmt::Signed);
        assert_eq!(apply_ops("eax, 0x41", 0x10, &fm).as_deref(), Some("eax, 'A'"));
        assert_eq!(apply_ops("dword ptr [rbp + 0x41], 0xffffffff", 0x10, &fm).as_deref(), Some("dword ptr [rbp + 'A'], -1"));
        assert_eq!(apply_ops("eax, 0x41", 0x11, &fm), None);   // another instruction
        assert_eq!(apply_ops("r8, r9", 0x10, &fm), None);        // register digits are not numbers
    }
}
