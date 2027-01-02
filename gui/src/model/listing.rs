//! The data listing (Ghidra's Listing, IDA's View-A for data): the bytes around an address cut into one row
//! per data item -- pointers resolved to their target's name, strings as text, zero runs collapsed, labels and
//! xref counts on the rows that have them. `build_rows` is pure (bytes + facts -> rows); `load` fetches the
//! bytes (`readstatic`) and the facts (one `sql` batch over names / xrefs / strings / sections) for a window.
use super::funcs::ModuleData;
use crate::rm::{Backend, Cancel, RmError};
use crate::util::{hex, jnum};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub name: String,
    pub rva: u64,
    pub vsize: u64,
    pub exec: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enc {
    Ascii,
    Utf16,
}

#[derive(Clone, Debug)]
pub struct StrItem {
    pub text: String,
    pub enc: Enc,
}

/// What the database knows about the window and about the targets its pointers reach.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub image_base: u64,
    pub image_size: u64,
    pub sections: Vec<Section>,
    /// Names in effect (functions and data), by RVA: for labels and pointer targets.
    pub names: HashMap<u64, String>,
    /// References to each address (any kind): rows with some get an `XREF[n]` marker.
    pub xrefs: HashMap<u64, u32>,
    /// String literals by start RVA: in the window (shown as strings) and at pointer targets (shown as comments).
    pub strings: BTreeMap<u64, StrItem>,
}

impl Facts {
    pub fn section_of(&self, rva: u64) -> Option<&Section> {
        self.sections.iter().find(|s| rva >= s.rva && rva < s.rva + s.vsize.max(1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowKind {
    /// An 8-byte pointer into the image (`dq <target>`).
    Ptr,
    /// A 4-byte RVA of a function (MSVC tables), only in runs of two or more.
    Rva32,
    Str,
    /// A long run of zero bytes, one row.
    Zeros,
    /// Zero padding up to the next 8-byte boundary.
    Align,
    Qword,
    Dword,
    Byte,
}

#[derive(Clone, Debug)]
pub struct Row {
    pub rva: u64,
    pub len: u32,
    pub kind: RowKind,
    /// The name at this address (or a generated `off_` / `qword_` / ... one when something references it).
    pub label: Option<String>,
    pub xrefs: u32,
    /// Section name (for the address column).
    pub section: String,
    /// `dq`, `dd`, `db`, `ds`, `unicode`, `align`, `??`.
    pub mnem: &'static str,
    /// The interpreted value: the target's name, the string, the number.
    pub value: String,
    /// Where the value points, when it is a navigable address (RVA).
    pub target: Option<u64>,
    /// Extra text after the value (`; "string"`, `; f32 ...`, `; start of .rdata`).
    pub comment: String,
    /// Up to 8 bytes as compact hex (a trailing `..` when the item is longer).
    pub bytes: String,
}

fn rd(b: &[u8], i: usize, n: usize) -> Option<u64> {
    let s = b.get(i..i + n)?;
    let mut v = 0u64;
    for (k, x) in s.iter().enumerate() {
        v |= (*x as u64) << (8 * k);
    }
    Some(v)
}

fn compact(b: &[u8]) -> String {
    let mut s: String = b.iter().take(8).map(|x| format!("{:02X}", x)).collect::<Vec<_>>().join(" ");
    if b.len() > 8 {
        s.push_str(" ..");
    }
    s
}

fn escape(t: &str, max: usize) -> String {
    let mut o = String::new();
    for (n, c) in t.chars().enumerate() {
        if n >= max {
            o.push_str("...");
            break;
        }
        match c {
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\x{:02X}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

/// The name a pointer to `t` (an RVA) shows: the function (+offset) for code, the data's name, or a generated one.
pub fn target_name(t: u64, f: &Facts, md: &ModuleData) -> String {
    let va = f.image_base + t;
    if let Some(n) = f.names.get(&t) {
        return n.clone();
    }
    let exec = f.section_of(t).map(|s| s.exec).unwrap_or(false);
    if exec {
        if let Some(func) = md.containing(t) {
            return if func.rva == t { func.name.clone() } else { format!("{}+0x{:X}", func.name, t - func.rva) };
        }
        return format!("loc_{:X}", va);
    }
    if f.strings.contains_key(&t) {
        return format!("asc_{:X}", va);
    }
    format!("unk_{:X}", va)
}

/// An in-image pointer: the RVA it points at (inside a section), if the qword is one.
fn as_ptr(v: u64, f: &Facts) -> Option<u64> {
    if v < f.image_base || v >= f.image_base + f.image_size.max(1) {
        return None;
    }
    let t = v - f.image_base;
    f.section_of(t).map(|_| t)
}

/// A dword that is exactly a function's start RVA (MSVC RVA tables), in a non-code section.
fn as_rva_fn(v: u64, md: &ModuleData) -> bool {
    v >= 0x1000 && md.find(v).is_some()
}

fn f32_nice(d: u32) -> Option<f32> {
    let x = f32::from_bits(d);
    (d >= 0x1000_0000 && x.is_normal() && x.abs() > 1e-4 && x.abs() < 1e7).then_some(x)
}

/// Cut `bytes` (read at `base`) into listing rows. `focus` always starts a row of its own.
pub fn build_rows(base: u64, bytes: &[u8], focus: u64, f: &Facts, md: &ModuleData) -> Vec<Row> {
    let end = base + bytes.len() as u64;
    // addresses where an item must start: named, referenced, strings, section starts, the navigated address
    let mut bounds: Vec<u64> = f.names.keys().chain(f.xrefs.keys()).chain(f.strings.keys()).copied().chain(f.sections.iter().map(|s| s.rva)).filter(|r| *r > base && *r < end).collect();
    if focus > base && focus < end {
        bounds.push(focus);
    }
    bounds.sort_unstable();
    bounds.dedup();
    let next_bound = |p: u64| -> u64 {
        match bounds.binary_search(&(p + 1)) {
            Ok(i) => bounds[i],
            Err(i) => bounds.get(i).copied().unwrap_or(end),
        }
    };
    let at = |p: u64| (p - base) as usize;
    let mut rows = vec![];
    let mut p = base;
    while p < end {
        let i = at(p);
        let lim = next_bound(p); // the item may not run past this
        let room = (lim - p) as usize;
        let sec = f.section_of(p);
        let exec = sec.map(|s| s.exec).unwrap_or(false);
        let mut row = Row {
            rva: p,
            len: 1,
            kind: RowKind::Byte,
            label: f.names.get(&p).cloned(),
            xrefs: f.xrefs.get(&p).copied().unwrap_or(0),
            section: sec.map(|s| s.name.clone()).unwrap_or_default(),
            mnem: "db",
            value: String::new(),
            target: None,
            comment: if sec.map(|s| s.rva == p).unwrap_or(false) { format!("start of {}", sec.unwrap().name) } else { String::new() },
            bytes: String::new(),
        };
        let mut done = false;
        // a string literal
        if let Some(s) = f.strings.get(&p) {
            let unit = if s.enc == Enc::Utf16 { 2 } else { 1 };
            // up to and including the terminator, as long as it stays in the buffer and before the next item
            let mut n = 0usize;
            let max = (end - p) as usize;
            while n + unit <= max && rd(bytes, i + n, unit) != Some(0) {
                n += unit;
            }
            if n + unit <= max {
                n += unit;
            }
            if n >= unit {
                row.kind = RowKind::Str;
                row.len = n as u32;
                row.mnem = if s.enc == Enc::Utf16 { "unicode" } else { "ds" };
                row.value = format!("{}\"{}\"", if s.enc == Enc::Utf16 { "u" } else { "" }, escape(&s.text, 160));
                done = true;
            }
        }
        // an in-image pointer, at an 8-byte boundary
        if !done && p % 8 == 0 && room >= 8 {
            if let Some(t) = rd(bytes, i, 8).and_then(|v| as_ptr(v, f)) {
                row.kind = RowKind::Ptr;
                row.len = 8;
                row.mnem = "dq";
                row.value = target_name(t, f, md);
                row.target = Some(t);
                if let Some(s) = f.strings.get(&t) {
                    row.comment = format!("{}\"{}\"", if s.enc == Enc::Utf16 { "u" } else { "" }, escape(&s.text, 80));
                }
                done = true;
            }
        }
        // zeros: a long run is one row; short padding up to the next 8-byte boundary is `align`
        if !done && bytes[i] == 0 {
            let mut n = 0usize;
            while n < room && bytes[i + n] == 0 {
                n += 1;
            }
            let to_align = ((8 - p % 8) % 8) as usize;
            if to_align > 0 && n >= to_align {
                row.kind = RowKind::Align;
                row.len = to_align as u32;
                row.mnem = "align";
                row.value = "8".into();
                done = true;
            } else if n >= 16 {
                // keep the run ending at an 8-byte boundary when it can, so what follows stays aligned
                let e = p + n as u64;
                let n2 = if e % 8 != 0 && e < lim && (e & !7) > p { (e & !7) - p } else { n as u64 };
                row.kind = RowKind::Zeros;
                row.len = n2 as u32;
                row.mnem = "??";
                row.value = format!("0x{:X} zero bytes", n2);
                done = true;
            }
        }
        // a run of 4-byte function RVAs (outside code)
        if !done && !exec && p % 4 == 0 && room >= 4 {
            let v = rd(bytes, i, 4).unwrap_or(0);
            if as_rva_fn(v, md) {
                let prev = (p >= base + 4).then(|| rd(bytes, i - 4, 4)).flatten().map(|x| as_rva_fn(x, md)).unwrap_or(false);
                let next = rd(bytes, i + 4, 4).map(|x| as_rva_fn(x, md)).unwrap_or(false);
                if prev || next {
                    row.kind = RowKind::Rva32;
                    row.len = 4;
                    row.mnem = "ddrva";
                    row.value = target_name(v, f, md);
                    row.target = Some(v);
                    done = true;
                }
            }
        }
        if !done {
            if p % 8 == 0 && room >= 8 {
                let v = rd(bytes, i, 8).unwrap();
                row.kind = RowKind::Qword;
                row.len = 8;
                row.mnem = "dq";
                row.value = format!("0x{:X}", v);
                if let (Some(a), Some(b)) = (f32_nice(v as u32), f32_nice((v >> 32) as u32)) {
                    if row.comment.is_empty() {
                        row.comment = format!("f32 {}, {}", a, b);
                    }
                }
            } else if p % 4 == 0 && room >= 4 {
                let v = rd(bytes, i, 4).unwrap() as u32;
                row.kind = RowKind::Dword;
                row.len = 4;
                row.mnem = "dd";
                row.value = format!("0x{:X}", v);
                if let Some(a) = f32_nice(v) {
                    if row.comment.is_empty() {
                        row.comment = format!("f32 {}", a);
                    }
                }
            } else {
                let b = bytes[i];
                row.value = format!("0x{:02X}", b);
                if b.is_ascii_graphic() || b == b' ' {
                    row.comment = format!("'{}'", b as char);
                }
            }
        }
        if row.label.is_none() && row.xrefs > 0 {
            let va = f.image_base + p;
            let pre = match row.kind {
                RowKind::Ptr | RowKind::Rva32 => "off",
                RowKind::Str => "asc",
                RowKind::Qword => "qword",
                RowKind::Dword => "dword",
                RowKind::Byte => "byte",
                _ => "unk",
            };
            row.label = Some(format!("{}_{:X}", pre, va));
        }
        row.bytes = compact(&bytes[i..i + row.len as usize]);
        p += row.len as u64;
        rows.push(row);
    }
    rows
}

/// The row that holds `rva` (the last row starting at or before it).
pub fn row_of(rows: &[Row], rva: u64) -> Option<usize> {
    match rows.binary_search_by_key(&rva, |r| r.rva) {
        Ok(i) => Some(i),
        Err(0) => None,
        Err(i) => Some(i - 1),
    }
}

/// A loaded window: the bytes, the rows, the address it was opened at.
pub struct ListingDoc {
    pub base: u64,
    pub bytes: Vec<u8>,
    pub rows: Vec<Row>,
    pub focus: u64,
}

fn rows(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

/// Read the facts batch (`sql --json` with several statements: an array of row arrays).
pub fn parse_facts(v: &Value, f: &mut Facts) {
    let sets: Vec<Vec<Value>> = match v {
        Value::Array(a) if a.first().map(|x| x.is_array()).unwrap_or(false) => a.iter().map(rows).collect(),
        Value::Array(a) => vec![a.clone()],
        _ => vec![],
    };
    for set in sets {
        for r in set {
            if r.get("vsize").is_some() {
                if let (Some(rva), Some(vs)) = (jnum(&r["rva"]), jnum(&r["vsize"])) {
                    f.sections.push(Section { name: r["name"].as_str().unwrap_or("").to_string(), rva, vsize: vs, exec: jnum(&r["exec"]).unwrap_or(0) != 0 });
                }
            } else if r.get("display").is_some() {
                if let (Some(rva), Some(n)) = (jnum(&r["rva"]), r["display"].as_str()) {
                    if !n.is_empty() {
                        f.names.insert(rva, n.to_string());
                    }
                }
            } else if r.get("dst").is_some() {
                if let (Some(d), Some(n)) = (jnum(&r["dst"]), jnum(&r["n"])) {
                    f.xrefs.insert(d, n as u32);
                }
            } else if r.get("encoding").is_some() {
                if let (Some(rva), Some(t)) = (jnum(&r["rva"]), r["text"].as_str()) {
                    let enc = if r["encoding"].as_str() == Some("utf16") { Enc::Utf16 } else { Enc::Ascii };
                    f.strings.insert(rva, StrItem { text: t.to_string(), enc });
                }
            }
        }
    }
}

/// The PE file's bytes at `[rva, rva + size)` as the loaded image holds them: section raw data at its RVA, zeros
/// for uninitialised data, gaps and the headers (what `readstatic` reads). None when the file is not a PE this can map.
pub fn read_image(path: &std::path::Path, rva: u64, size: usize) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let mut hdr = vec![0u8; 0x1000];
    let n = f.read(&mut hdr).ok()?;
    hdr.truncate(n);
    let u16at = |b: &[u8], o: usize| b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]));
    let u32at = |b: &[u8], o: usize| b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()));
    if hdr.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = u32at(&hdr, 0x3C)? as usize;
    if hdr.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = u16at(&hdr, pe + 6)? as usize;
    let opt = u16at(&hdr, pe + 20)? as usize;
    let st = pe + 24 + opt;
    let need = st + nsec * 40;
    if need > hdr.len() {
        hdr.resize(need, 0);
        f.seek(SeekFrom::Start(0)).ok()?;
        f.read_exact(&mut hdr).ok()?;
    }
    let mut out = vec![0u8; size];
    let (lo, hi) = (rva, rva + size as u64);
    // (file range start, rva start, length): each section's raw data (the headers read as zeros, as in `readstatic`)
    let mut pieces: Vec<(u64, u64, u64)> = vec![];
    for k in 0..nsec {
        let o = st + k * 40;
        let (vs, va, raw, ptr) = (u32at(&hdr, o + 8)? as u64, u32at(&hdr, o + 12)? as u64, u32at(&hdr, o + 16)? as u64, u32at(&hdr, o + 20)? as u64);
        pieces.push((ptr, va, raw.min(if vs == 0 { raw } else { vs })));
    }
    for (fo, va, len) in pieces {
        let (a, z) = (va.max(lo), (va + len).min(hi));
        if a >= z {
            continue;
        }
        f.seek(SeekFrom::Start(fo + (a - va))).ok()?;
        let dst = &mut out[(a - lo) as usize..(z - lo) as usize];
        let mut got = 0;
        while got < dst.len() {
            match f.read(&mut dst[got..]) {
                Ok(0) => break, // past the end of the file: stays zero
                Ok(k) => got += k,
                Err(_) => return None,
            }
        }
    }
    Some(out)
}

/// The bytes at `[lo, lo + size)`: straight from the file when it is a PE this can map (a cold `readstatic`
/// re-reads the whole image, ~1.5 s on a big one), else through the CLI.
pub fn read_bytes(be: &Backend, md: &ModuleData, lo: u64, size: u64, c: &Cancel) -> Result<Vec<u8>, RmError> {
    let path = if md.path.is_empty() { None } else { Some(be.env.root.join(&md.path)) };
    let mut b = match path.and_then(|p| read_image(&p, lo, size as usize)) {
        Some(b) => b,
        None => crate::app::misc::parse_hexdump(&be.cli(&["readstatic", &md.name, &hex(lo), &size.to_string()], c)?),
    };
    b.truncate(size as usize);
    Ok(b)
}

/// Read `[lo, hi)` and what the database knows about it, and build the rows.
pub fn load(be: &Backend, md: &ModuleData, lo: u64, hi: u64, focus: u64, c: &Cancel) -> Result<ListingDoc, RmError> {
    let mut bytes = read_bytes(be, md, lo, (hi - lo).max(16), c)?;
    let hi = lo + bytes.len() as u64;
    let mut f = Facts { image_base: md.image_base, image_size: md.image_size, ..Default::default() };
    // the facts reach a little before the window, so a string the window starts inside of can be shown whole
    let qlo = lo.saturating_sub(0x1000);
    let q = format!(
        "SELECT name, rva, vsize, exec FROM sections; \
         SELECT iat_rva AS rva, dll || '!' || COALESCE(name, '#' || ordinal) AS display FROM imports WHERE iat_rva >= {qlo} AND iat_rva < {hi}; \
         SELECT iat_rva AS dst, count(*) AS n FROM import_refs WHERE iat_rva >= {qlo} AND iat_rva < {hi} GROUP BY iat_rva; \
         SELECT rva, display FROM names WHERE rva >= {qlo} AND rva < {hi}; \
         SELECT dst, count(*) AS n FROM xrefs WHERE dst >= {qlo} AND dst < {hi} GROUP BY dst; \
         SELECT rva, text, encoding FROM strings WHERE rva >= {qlo} AND rva < {hi}"
    );
    let v = be.cli_json(&["sql", &md.name, &q, "--json", "--limit", "0"], c)?;
    parse_facts(&v, &mut f);
    let lo0 = lo;
    let lo = f.strings.range(..lo).filter(|(r, s)| **r + (s.text.chars().count() as u64 + 1) * if s.enc == Enc::Utf16 { 2 } else { 1 } > lo).map(|(r, _)| *r).next().unwrap_or(lo);
    if lo < lo0 {
        let mut head = read_bytes(be, md, lo, lo0 - lo, c)?;
        head.resize((lo0 - lo) as usize, 0);
        head.extend_from_slice(&bytes);
        bytes = head;
    }
    // the targets the window's pointers reach (outside it): their names and strings
    let mut targets: Vec<u64> = vec![];
    let mut p = (lo + 7) & !7; // qwords at 8-aligned RVAs
    while p + 8 <= hi {
        if let Some(t) = rd(&bytes, (p - lo) as usize, 8).and_then(|v| as_ptr(v, &f)) {
            if !(lo..hi).contains(&t) && !f.section_of(t).map(|s| s.exec).unwrap_or(false) {
                targets.push(t);
            }
        }
        p += 8;
    }
    targets.sort_unstable();
    targets.dedup();
    targets.truncate(4000);
    if !targets.is_empty() {
        let list = targets.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(",");
        // RTTI complete object locators (the slot before a vtable) are named after their class; real names win
        let q = format!(
            "SELECT rva, text, encoding FROM strings WHERE rva IN ({list}); \
             SELECT col AS rva, class || '::`RTTI Complete Object Locator''' AS display FROM vtables WHERE col IN ({list}) GROUP BY col; \
             SELECT rva, display FROM names WHERE rva IN ({list})"
        );
        if let Ok(v) = be.cli_json(&["sql", &md.name, &q, "--json", "--limit", "0"], c) {
            parse_facts(&v, &mut f);
        }
    }
    let rows = build_rows(lo, &bytes, focus, &f, md);
    Ok(ListingDoc { base: lo, bytes, rows, focus })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Func;

    const IB: u64 = 0x1_4000_0000;

    fn md() -> ModuleData {
        let f = |rva, size, name: &str| Func { rva, size, name: name.into(), named: true, ..Default::default() };
        ModuleData { name: "t.dll".into(), image_base: IB, image_size: 0x10000, funcs: vec![f(0x1000, 0x40, "alpha"), f(0x1040, 0x40, "beta"), f(0x1100, 0x20, "gamma")], ..Default::default() }
    }

    fn facts() -> Facts {
        Facts {
            image_base: IB,
            image_size: 0x10000,
            sections: vec![
                Section { name: ".text".into(), rva: 0x1000, vsize: 0x1000, exec: true },
                Section { name: ".rdata".into(), rva: 0x2000, vsize: 0x1000, exec: false },
            ],
            ..Default::default()
        }
    }

    fn q(v: u64) -> [u8; 8] {
        v.to_le_bytes()
    }

    #[test]
    fn vtable_reads_as_function_names() {
        let (md, mut f) = (md(), facts());
        f.names.insert(0x2000, "C::`vftable'".into());
        f.xrefs.insert(0x2000, 3);
        let mut b = vec![];
        for v in [IB + 0x1000, IB + 0x1040, IB + 0x1108, IB + 0x2100] {
            b.extend_from_slice(&q(v));
        }
        let r = build_rows(0x2000, &b, 0x2000, &f, &md);
        assert_eq!(r.len(), 4);
        assert!(r.iter().all(|x| x.kind == RowKind::Ptr && x.len == 8 && x.mnem == "dq"));
        assert_eq!(r[0].label.as_deref(), Some("C::`vftable'"));
        assert_eq!(r[0].xrefs, 3);
        assert_eq!(r[0].value, "alpha");
        assert_eq!(r[0].target, Some(0x1000));
        assert_eq!(r[1].value, "beta");
        assert_eq!(r[2].value, "gamma+0x8");
        assert_eq!(r[3].value, format!("unk_{:X}", IB + 0x2100));
        assert_eq!(r[0].section, ".rdata");
        assert_eq!(r[0].bytes, "00 10 00 40 01 00 00 00");
    }

    #[test]
    fn strings_zeros_align_and_focus() {
        let (md, mut f) = (md(), facts());
        f.strings.insert(0x2000, StrItem { text: "hello".into(), enc: Enc::Ascii });
        f.strings.insert(0x2008, StrItem { text: "hi".into(), enc: Enc::Utf16 });
        let mut b = b"hello\0\0\0".to_vec(); // string, then 2 bytes of padding
        b.extend_from_slice(&[b'h', 0, b'i', 0, 0, 0, 0, 0]); // utf16 + 2 pad bytes
        b.extend_from_slice(&[0u8; 48]); // a long zero run, cut by the focus at 0x2030
        b.extend_from_slice(&q(0x1234));
        let r = build_rows(0x2000, &b, 0x2030, &f, &md);
        let k: Vec<(u64, RowKind, u32)> = r.iter().map(|x| (x.rva, x.kind, x.len)).collect();
        assert_eq!(
            k,
            vec![
                (0x2000, RowKind::Str, 6),
                (0x2006, RowKind::Align, 2),
                (0x2008, RowKind::Str, 6),
                (0x200E, RowKind::Align, 2),
                (0x2010, RowKind::Zeros, 0x20),
                (0x2030, RowKind::Zeros, 0x10),
                (0x2040, RowKind::Qword, 8),
            ]
        );
        assert_eq!(r[0].value, "\"hello\"");
        assert_eq!(r[2].value, "u\"hi\"");
        assert_eq!(r[6].value, "0x1234");
        assert_eq!(row_of(&r, 0x2034), Some(5));
    }

    #[test]
    fn pointer_to_string_gets_comment_and_rva_runs() {
        let (md, mut f) = (md(), facts());
        f.strings.insert(0x2800, StrItem { text: "assert \"x\"".into(), enc: Enc::Ascii });
        f.xrefs.insert(0x2010, 1);
        let mut b = q(IB + 0x2800).to_vec();
        b.extend_from_slice(&q(0)[..8]);
        b.extend_from_slice(&0x1000u32.to_le_bytes());
        b.extend_from_slice(&0x1040u32.to_le_bytes());
        b.extend_from_slice(&0x1100u32.to_le_bytes()); // lone after a run: still part of it (prev is one)
        b.extend_from_slice(&7u32.to_le_bytes());
        let r = build_rows(0x2000, &b, 0x2000, &f, &md);
        assert_eq!(r[0].kind, RowKind::Ptr);
        assert_eq!(r[0].value, format!("asc_{:X}", IB + 0x2800));
        assert_eq!(r[0].comment, "\"assert \\\"x\\\"\"");
        assert_eq!(r[1].kind, RowKind::Qword); // 8 zero bytes: too short to collapse, aligned
        let rv: Vec<&str> = r.iter().filter(|x| x.kind == RowKind::Rva32).map(|x| x.value.as_str()).collect();
        assert_eq!(rv, vec!["alpha", "beta", "gamma"]);
        assert_eq!(r[2].label.as_deref(), Some(&*format!("off_{:X}", IB + 0x2010)));
        assert_eq!(r.last().unwrap().kind, RowKind::Dword);
    }

    #[test]
    fn a_lone_rva_is_just_a_number_and_unaligned_bytes_are_bytes() {
        let (md, f) = (md(), facts());
        let mut b = vec![0x41u8, 0x42, 0x43];
        b.extend_from_slice(&0x1000u32.to_le_bytes());
        let r = build_rows(0x2001, &b, 0x2001, &f, &md);
        assert_eq!(r[0].kind, RowKind::Byte);
        assert_eq!(r[0].comment, "'A'");
        let last = r.last().unwrap();
        assert_eq!((last.rva, last.kind, last.value.as_str()), (0x2004, RowKind::Dword, "0x1000"));
    }

    #[test]
    fn facts_batch_parses() {
        let v: Value = serde_json::from_str(r#"[[{"name":".text","rva":"0x1000","vsize":4096,"exec":1}],[{"rva":"0x2000","display":"g_table"}],[{"dst":"0x2000","n":4}],[{"rva":"0x2100","text":"abc","encoding":"utf16"}]]"#).unwrap();
        let mut f = Facts::default();
        parse_facts(&v, &mut f);
        assert_eq!(f.sections, vec![Section { name: ".text".into(), rva: 0x1000, vsize: 4096, exec: true }]);
        assert_eq!(f.names.get(&0x2000).map(|s| s.as_str()), Some("g_table"));
        assert_eq!(f.xrefs.get(&0x2000), Some(&4));
        assert_eq!(f.strings.get(&0x2100).map(|s| s.enc), Some(Enc::Utf16));
    }

    /// Against the real CLI and a real module (read-only verbs). `RM_LISTING_ROOT=<project> RM_LISTING_MODULE=<m>
    /// RM_LISTING_AT=<rva> cargo test -- --ignored live_listing --nocapture` prints the rows.
    #[test]
    #[ignore]
    fn live_listing() {
        let root = std::env::var("RM_LISTING_ROOT").expect("RM_LISTING_ROOT");
        let module = std::env::var("RM_LISTING_MODULE").expect("RM_LISTING_MODULE");
        let at = crate::util::parse_num(&std::env::var("RM_LISTING_AT").expect("RM_LISTING_AT")).unwrap();
        let exe = std::path::PathBuf::from(std::env::var("RM_LISTING_EXE").unwrap_or_else(|_| format!("{}/build/reverseme", root)));
        let be = Backend::new(crate::rm::backend::Env { exe, root: root.into(), annot: None, timeout_secs: 120, extra: vec![] });
        let c = Cancel::new();
        let md = crate::model::loaders::load_module(&be, &module, &c).unwrap();
        for k in 0..2 {
            let t0 = std::time::Instant::now();
            let _ = load(&be, &md, at + k * 0x1000, at + k * 0x1000 + 0x4000, at, &c).unwrap();
            println!("warm-up read {k}: {:?}", t0.elapsed());
        }
        let t0 = std::time::Instant::now();
        let d = load(&be, &md, at.saturating_sub(0x40), at + 0x200, at, &c).unwrap();
        println!("{} rows from {} bytes in {:?}", d.rows.len(), d.bytes.len(), t0.elapsed());
        for r in &d.rows {
            println!("{:>7}:{:X} {:<26} {:>9} {:<34} {:<7} {} {}", r.section, md.image_base + r.rva, r.bytes, if r.xrefs > 0 { format!("XREF[{}]", r.xrefs) } else { String::new() }, r.label.clone().unwrap_or_default(), r.mnem, r.value, if r.comment.is_empty() { String::new() } else { format!("; {}", r.comment) });
        }
        assert!(row_of(&d.rows, at).is_some());
        // the direct file read must match the CLI's `readstatic` byte for byte (header, sections, .data tail)
        for (a, n) in [(0u64, 0x400usize), (at.saturating_sub(0x40), 0x240), (md.image_size.saturating_sub(0x100), 0x100), (0xFF0, 0x40), (0x1E04000 + 0x3E6200 - 0x20, 0x60)] {
            let t = be.cli(&["readstatic", &md.name, &hex(a), &n.to_string()], &c).unwrap();
            let want = crate::app::misc::parse_hexdump(&t);
            let got = read_image(&be.env.root.join(&md.path), a, want.len()).unwrap();
            assert_eq!(got, want, "bytes at 0x{:X}", a);
            println!("read_image == readstatic at 0x{:X} ({} bytes)", a, want.len());
        }
    }
}
