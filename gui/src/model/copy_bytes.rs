//! Copy special, bytes: hex / C array / Python / C string, and wildcard byte patterns (IDA, x64dbg, YARA, Ghidra).
use super::insnjson::InsnRec;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ByteFmt {
    Spaced,
    Compact,
    CArray,
    Python,
    CString,
}

pub fn fmt_bytes(b: &[u8], f: ByteFmt) -> String {
    match f {
        ByteFmt::Spaced => b.iter().map(|x| format!("{:02X}", x)).collect::<Vec<_>>().join(" "),
        ByteFmt::Compact => b.iter().map(|x| format!("{:02X}", x)).collect(),
        ByteFmt::CArray => format!("{{{}}}", b.iter().map(|x| format!("0x{:02X}", x)).collect::<Vec<_>>().join(",")),
        ByteFmt::Python => format!("b\"{}\"", b.iter().map(|x| format!("\\x{:02x}", x)).collect::<String>()),
        ByteFmt::CString => {
            let mut s = String::from("\"");
            let mut after_hex = false;
            for &x in b {
                let c = x as char;
                let plain = x.is_ascii_graphic() || x == b' ';
                // a hex digit right after \xNN would extend the escape in C: escape it as well
                if plain && !(after_hex && c.is_ascii_hexdigit()) && c != '"' && c != '\\' && c != '?' {
                    s.push(c);
                    after_hex = false;
                } else {
                    s.push_str(&format!("\\x{:02x}", x));
                    after_hex = true;
                }
            }
            s.push('"');
            s
        }
    }
}

/// What to turn into `??`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WildMode {
    /// Relocated fields, RIP-relative displacements and relative branch targets.
    Disp,
    /// Also every other displacement and every immediate.
    DispImm,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PatFmt {
    /// `48 8B ?? ?? ?? ?? 48 85 C0` (IDA, x64dbg).
    Ida,
    /// `{ 48 8B ?? ?? }` (YARA, Ghidra, ImHex).
    Braced,
    /// `"\x48\x8B\x00\x00" "xx??"`
    CMask,
}

fn wild_range(w: &mut [bool], off: usize, len: usize) {
    for i in off..(off + len).min(w.len()) {
        w[i] = true;
    }
}

/// One entry per byte: Some(byte) kept, None wildcarded.
pub fn pattern_of(insns: &[&InsnRec], mode: WildMode) -> Vec<Option<u8>> {
    let mut out = vec![];
    for i in insns {
        let mut w = vec![false; i.bytes.len()];
        for &r in &i.reloc_offs {
            let r = r as usize;
            let n = if r == i.disp_off as usize && i.disp_len > 0 { i.disp_len as usize } else if r == i.imm_off as usize && i.imm_len > 0 { i.imm_len as usize } else { 8 };
            wild_range(&mut w, r, n);
        }
        if i.rip_rel && i.disp_len > 0 {
            wild_range(&mut w, i.disp_off as usize, i.disp_len as usize);
        }
        if i.target.is_some() && i.imm_len > 0 {
            wild_range(&mut w, i.imm_off as usize, i.imm_len as usize);
        }
        if mode == WildMode::DispImm {
            if i.disp_len > 0 {
                wild_range(&mut w, i.disp_off as usize, i.disp_len as usize);
            }
            if i.imm_len > 0 {
                wild_range(&mut w, i.imm_off as usize, i.imm_len as usize);
            }
        }
        out.extend(i.bytes.iter().zip(w).map(|(b, wild)| (!wild).then_some(*b)));
    }
    out
}

pub fn fmt_pattern(p: &[Option<u8>], f: PatFmt) -> String {
    let one = |x: &Option<u8>| x.map(|b| format!("{:02X}", b)).unwrap_or_else(|| "??".into());
    match f {
        PatFmt::Ida => p.iter().map(one).collect::<Vec<_>>().join(" "),
        PatFmt::Braced => format!("{{ {} }}", p.iter().map(one).collect::<Vec<_>>().join(" ")),
        PatFmt::CMask => {
            let b: String = p.iter().map(|x| format!("\\x{:02X}", x.unwrap_or(0))).collect();
            let m: String = p.iter().map(|x| if x.is_some() { 'x' } else { '?' }).collect();
            format!("\"{}\" \"{}\"", b, m)
        }
    }
}

/// How many bytes are fixed (not wildcarded).
pub fn fixed_bytes(p: &[Option<u8>]) -> usize {
    p.iter().filter(|x| x.is_some()).count()
}

pub fn yara_rule(name: &str, module: &str, range: &str, p: &[Option<u8>]) -> String {
    let id: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    let body = fmt_pattern(p, PatFmt::Braced);
    format!(
        "rule {id}\n{{\n    meta:\n        description = \"byte pattern of {name}\"\n        module = \"{module}\"\n        range = \"{range}\"\n        fixed_bytes = {} of {}\n        source = \"ReverseMe\"\n    strings:\n        $code = {body}\n    condition:\n        $code\n}}\n",
        fixed_bytes(p),
        p.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::insnjson::{parse, tests::sample};

    #[test]
    fn byte_formats() {
        let b = [0x48u8, 0x89, 0x5C, 0x24, 0x08];
        assert_eq!(fmt_bytes(&b, ByteFmt::Spaced), "48 89 5C 24 08");
        assert_eq!(fmt_bytes(&b, ByteFmt::Compact), "48895C2408");
        assert_eq!(fmt_bytes(&b, ByteFmt::CArray), "{0x48,0x89,0x5C,0x24,0x08}");
        assert_eq!(fmt_bytes(&b, ByteFmt::Python), "b\"\\x48\\x89\\x5c\\x24\\x08\"");
        assert_eq!(fmt_bytes(&b, ByteFmt::CString), "\"H\\x89\\x5c$\\x08\"");
        // a hex digit after an escape must be escaped too, quotes and backslashes always
        assert_eq!(fmt_bytes(&[0x01, b'A', b'z', b'"', b'\\'], ByteFmt::CString), "\"\\x01\\x41z\\x22\\x5c\"");
        assert_eq!(fmt_bytes(&[], ByteFmt::Spaced), "");
    }

    #[test]
    fn pattern_wildcards_rip_relative_branch_and_reloc() {
        let t = parse(&sample()).unwrap();
        let all: Vec<&InsnRec> = t.insns.iter().collect();
        let p = pattern_of(&all, WildMode::Disp);
        let s = fmt_pattern(&p, PatFmt::Ida);
        // push rbx | mov rax,[rip+d32] | call rel32 | movabs rcx,imm64 (relocated) | ret
        assert_eq!(s, "40 53 48 8B 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 B9 ?? ?? ?? ?? ?? ?? ?? ?? C3");
        assert_eq!(fmt_pattern(&p, PatFmt::Braced), format!("{{ {} }}", s));
        assert_eq!(fixed_bytes(&p), 9);
        let c = fmt_pattern(&p[..5], PatFmt::CMask);
        assert_eq!(c, "\"\\x40\\x53\\x48\\x8B\\x05\" \"xxxxx\"");
    }

    #[test]
    fn pattern_modes_differ_on_immediates_and_plain_displacements() {
        let t = parse(&sample()).unwrap();
        let sub = |bytes: &str, disp: (u8, u8), imm: (u8, u8)| InsnRec {
            bytes: bytes.split(' ').map(|b| u8::from_str_radix(b, 16).unwrap()).collect(),
            disp_off: disp.0,
            disp_len: disp.1,
            imm_off: imm.0,
            imm_len: imm.1,
            ..Default::default()
        };
        // mov dword ptr [rsp+0x28], 5  (disp8 at 4, imm32 at 5) / add rsp, 0x28
        let a = sub("C7 44 24 28 05 00 00 00", (3, 1), (4, 4));
        let b = sub("48 83 C4 28", (0, 0), (3, 1));
        let both = [&a, &b];
        assert_eq!(fmt_pattern(&pattern_of(&both, WildMode::Disp), PatFmt::Ida), "C7 44 24 28 05 00 00 00 48 83 C4 28");
        assert_eq!(fmt_pattern(&pattern_of(&both, WildMode::DispImm), PatFmt::Ida), "C7 44 24 ?? ?? ?? ?? ?? 48 83 C4 ??");
        let _ = t;
    }

    #[test]
    fn yara_skeleton() {
        let p = vec![Some(0x40), None, Some(0xC3)];
        let r = yara_rule("sub_180001000", "m.dll", "0x1000..0x1003", &p);
        assert!(r.starts_with("rule sub_180001000\n{"));
        assert!(r.contains("$code = { 40 ?? C3 }"));
        assert!(r.contains("fixed_bytes = 2 of 3"));
    }
}
