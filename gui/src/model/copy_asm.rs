//! Copy special, disassembly: listings, instructions only, assembler text, addresses.
use super::insnjson::{InsnRec, InsnTable};

/// `addr  bytes  mnemonic operands ; comment` - bytes padded to the widest in the selection.
pub fn listing(insns: &[&InsnRec]) -> String {
    let w = insns.iter().map(|i| i.bytes.len() * 3 - 1).max().unwrap_or(0);
    insns
        .iter()
        .map(|i| {
            let b = super::copy_bytes::fmt_bytes(&i.bytes, super::copy_bytes::ByteFmt::Spaced);
            let mut s = format!("{:X}  {:<w$}  {}", i.va, b, i.text, w = w);
            if !i.comment.is_empty() {
                s.push_str(&format!("   ; {}", i.comment));
            }
            s
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Just the instructions.
pub fn instructions_only(insns: &[&InsnRec]) -> String {
    insns.iter().map(|i| i.text.as_str()).collect::<Vec<_>>().join("\n")
}

/// Assembler text: `loc_` labels where the selection (or the function) has them, branch targets inside the function
/// rewritten to those labels, no addresses or bytes. `name_of(va)` names other targets (functions) when known.
pub fn assembler(insns: &[&InsnRec], table: &InsnTable, name_of: &dyn Fn(u64) -> Option<String>) -> String {
    let label_at = |rva: u64| table.labels.iter().find(|l| l.1 == rva).map(|l| l.0.clone());
    let mut out: Vec<String> = vec![];
    for i in insns {
        if let Some(l) = label_at(i.rva) {
            out.push(format!("{}:", l));
        }
        let mut t = i.text.clone();
        if let Some(tg) = i.target {
            let rva = tg.wrapping_sub(table.image_base);
            let name = label_at(rva).or_else(|| name_of(tg));
            if let Some(n) = name {
                t = t.replace(&format!("0x{:x}", tg), &n);
            }
        }
        out.push(format!("    {}", t));
    }
    out.join("\n")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddrFmt {
    Rva,
    Va,
}

/// One address per instruction.
pub fn addresses(insns: &[&InsnRec], f: AddrFmt) -> String {
    insns
        .iter()
        .map(|i| match f {
            AddrFmt::Rva => format!("0x{:X}", i.rva),
            AddrFmt::Va => format!("0x{:X}", i.va),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Total number of bytes of the instructions.
pub fn byte_count(insns: &[&InsnRec]) -> usize {
    insns.iter().map(|i| i.bytes.len()).sum()
}

/// Concatenated bytes (instructions in address order; gaps are not filled).
pub fn all_bytes(insns: &[&InsnRec]) -> Vec<u8> {
    insns.iter().flat_map(|i| i.bytes.iter().copied()).collect()
}

/// `module+0xRVA`
pub fn module_rva(module: &str, rva: u64) -> String {
    format!("{}+0x{:X}", module, rva)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::insnjson::{parse, tests::sample};

    #[test]
    fn listing_pads_bytes_and_keeps_comment() {
        let t = parse(&sample()).unwrap();
        let sel = t.select(&[0x1000, 0x1002]);
        let l = listing(&sel);
        assert_eq!(l, "180001000  40 53                 push rbx\n180001002  48 8B 05 34 12 00 00  mov rax, qword ptr [rip + 0x1234]   ; -> .data");
        assert_eq!(instructions_only(&sel), "push rbx\nmov rax, qword ptr [rip + 0x1234]");
        assert_eq!(byte_count(&sel), 9);
        assert_eq!(all_bytes(&sel).len(), 9);
    }

    #[test]
    fn assembler_uses_labels_and_names() {
        let mut t = parse(&sample()).unwrap();
        t.labels.push(("loc_2000".into(), 0x2000));
        let (a, b) = {
            let sel = t.select(&[0x1000, 0x1009]);
            (assembler(&sel, &t, &|_| None), assembler(&sel, &t, &|va| (va == 0x180002000).then(|| "helper".to_string())))
        };
        assert_eq!(a, "loc_1000:\n    push rbx\n    call loc_2000");
        assert!(b.contains("call loc_2000")); // a label beats a name
        t.labels.pop();
        let sel = t.select(&[0x1000, 0x1009]);
        let c = assembler(&sel, &t, &|va| (va == 0x180002000).then(|| "helper".to_string()));
        assert!(c.ends_with("call helper"));
    }

    #[test]
    fn address_lists() {
        let t = parse(&sample()).unwrap();
        let sel = t.select(&[0x1000, 0x1018]);
        assert_eq!(addresses(&sel, AddrFmt::Rva), "0x1000\n0x1018");
        assert_eq!(addresses(&sel, AddrFmt::Va), "0x180001000\n0x180001018");
        assert_eq!(module_rva("m.dll", 0x1A30), "m.dll+0x1A30");
    }
}
