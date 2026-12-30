//! A structure laid over bytes: every field with its place, type and value, for the hex editor.
//! The type comes from the module's catalog (imported or inferred types) or is typed in as C.
use super::tables::typecat::{Member, Members, TypeCatalog};
use std::collections::HashMap;

const MAX_FIELDS: usize = 4096;
/// Elements of an array of structs that are taken apart; the rest is one row.
const MAX_ELEMENTS: u64 = 64;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind { Uint, Int, Float, Char, Bool, Ptr, Raw }

#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    /// From the start of the structure.
    pub off: u64,
    pub size: u64,
    /// `header.e_magic`, `items[2].id`
    pub path: String,
    pub ty: String,
    pub depth: usize,
    pub kind: Kind,
    /// More than one of `kind` (an array of plain values).
    pub count: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Layout {
    pub name: String,
    pub size: u64,
    pub fields: Vec<Field>,
    /// Fields whose type is not known, or that were left out.
    pub notes: Vec<String>,
}

/// Structures typed in as C, by name; the last one is what gets laid out.
#[derive(Clone, Debug, Default)]
pub struct Typed { pub items: Vec<(String, u64, Vec<Member>)>, by_name: HashMap<String, usize> }

/// Size and kind of a built-in type.
pub fn builtin(ty: &str) -> Option<(u64, Kind)> {
    if ty.contains('*') || ty.contains("(") { return Some((8, Kind::Ptr)); }
    let words: Vec<&str> = ty.split_whitespace().filter(|w| !matches!(*w, "const" | "volatile")).collect();
    let unsigned = words.contains(&"unsigned");
    let rest: Vec<&str> = words.iter().copied().filter(|w| !matches!(*w, "unsigned" | "signed")).collect();
    let int = |n| Some((n, if unsigned { Kind::Uint } else { Kind::Int }));
    match rest.join(" ").as_str() {
        "u8" | "uint8_t" | "BYTE" | "_BYTE" | "UCHAR" | "byte" | "uint8" => Some((1, Kind::Uint)),
        "u16" | "uint16_t" | "WORD" | "_WORD" | "USHORT" | "uint16" => Some((2, Kind::Uint)),
        "u32" | "uint32_t" | "DWORD" | "_DWORD" | "ULONG" | "UINT" | "uint32" => Some((4, Kind::Uint)),
        "u64" | "uint64_t" | "QWORD" | "_QWORD" | "ULONGLONG" | "DWORD64" | "size_t" | "uintptr_t" | "uint64" => Some((8, Kind::Uint)),
        "i8" | "int8_t" | "__int8" | "int8" => int(1),
        "i16" | "int16_t" | "__int16" | "SHORT" | "short" | "short int" | "int16" => int(2),
        "i32" | "int32_t" | "__int32" | "LONG" | "INT" | "int" | "long" | "long int" | "int32" => int(4),
        "i64" | "int64_t" | "__int64" | "LONGLONG" | "long long" | "long long int" | "int64" | "intptr_t" => int(8),
        "" if unsigned => Some((4, Kind::Uint)),
        "char" | "CHAR" => if unsigned { Some((1, Kind::Uint)) } else { Some((1, Kind::Char)) },
        "wchar_t" | "WCHAR" => Some((2, Kind::Char)),
        "bool" | "_BOOL1" | "BOOLEAN" => Some((1, Kind::Bool)),
        "BOOL" | "_BOOL4" => Some((4, Kind::Bool)),
        "f32" | "float" | "FLOAT" => Some((4, Kind::Float)),
        "f64" | "double" => Some((8, Kind::Float)),
        "HANDLE" | "HMODULE" | "HWND" | "PVOID" | "LPVOID" | "LPCSTR" | "LPSTR" | "LPCWSTR" => Some((8, Kind::Ptr)),
        _ => None,
    }
}

/// "[4][2]" -> 8, "" -> 1, "[]" -> 0
fn elements(dims: &str) -> u64 {
    if dims.replace(' ', "").contains("[]") { return 0; }
    dims.split(['[', ']']).filter(|s| !s.trim().is_empty()).map(|s| crate::util::parse_num(s.trim()).unwrap_or(0)).fold(1u64, u64::saturating_mul)
}

enum Found<'a> { Plain(u64, Kind), Struct(&'a [Member], Option<u64>), Unknown }

pub struct Types<'a> { pub typed: &'a Typed, pub catalog: Option<&'a TypeCatalog> }

impl Types<'_> {
    fn find(&self, ty: &str, depth: usize) -> Found<'_> {
        if let Some((n, k)) = builtin(ty) { return Found::Plain(n, k); }
        let Some(name) = super::tables::typecat::base_type_name(ty) else { return Found::Unknown };
        if let Some(&i) = self.typed.by_name.get(name) { let t = &self.typed.items[i]; return Found::Struct(&t.2, Some(t.1)); }
        let Some(t) = self.catalog.and_then(|c| c.by_name.get(name).map(|&i| &c.items[i])) else { return Found::Unknown };
        match &t.members {
            Members::Fields(f) => Found::Struct(f, t.size),
            Members::Enum(_) => Found::Plain(t.size.filter(|s| matches!(s, 1 | 2 | 4 | 8)).unwrap_or(4), Kind::Int),
            Members::Typedef(to) if depth < 16 && to != ty => self.find(to, depth + 1),
            Members::Typedef(_) => Found::Unknown,
        }
    }

    pub fn layout(&self, name: &str) -> Result<Layout, String> {
        let Found::Struct(m, size) = self.find(name, 0) else { return Err(format!("No structure called {name}.")) };
        let mut l = Layout { name: name.into(), ..Default::default() };
        self.add(&mut l, m, 0, "", 0);
        let end = l.fields.iter().map(|f| f.off + f.size).max().unwrap_or(0);
        l.size = size.unwrap_or(0).max(end);
        Ok(l)
    }

    fn add(&self, l: &mut Layout, members: &[Member], base: u64, prefix: &str, depth: usize) {
        for m in members {
            if l.fields.len() >= MAX_FIELDS {
                if !l.notes.iter().any(|n| n.starts_with("Only the first")) { l.notes.push(format!("Only the first {MAX_FIELDS} fields are shown.")); }
                return;
            }
            let (off, n) = (base.saturating_add(m.off), elements(&m.dims));
            let path = format!("{prefix}{}", m.name);
            let one = |kind, size: u64, count| Field { off, size, path: path.clone(), ty: format!("{}{}", m.ty, m.dims), depth, kind, count };
            match self.find(&m.ty, 0) {
                Found::Plain(size, kind) => l.fields.push(one(kind, size.saturating_mul(n), n)),
                Found::Struct(inner, size) if depth < 12 && size.or(m.size).is_some_and(|s| s > 0) => {
                    let each = size.or(m.size).unwrap();
                    for i in 0..n.min(MAX_ELEMENTS) {
                        let p = if m.dims.is_empty() { format!("{path}.") } else { format!("{path}[{i}].") };
                        self.add(l, inner, off.saturating_add(i.saturating_mul(each)), &p, depth + 1);
                    }
                    if n > MAX_ELEMENTS {
                        l.fields.push(Field { off: off.saturating_add(MAX_ELEMENTS * each), size: (n - MAX_ELEMENTS).saturating_mul(each), path: format!("{path}[{MAX_ELEMENTS}..{n}]"), ty: m.ty.clone(), depth, kind: Kind::Raw, count: 1 });
                    }
                }
                _ => {
                    let size = m.size.unwrap_or(0);
                    if size == 0 { l.notes.push(format!("{path}: the size of {} is not known.", m.ty)); } else { l.fields.push(one(Kind::Raw, size, 1)); }
                }
            }
        }
    }
}

impl Typed {
    /// `struct A { u32 id; char name[16]; B items[2]; };` one or more. Natural alignment; `#pragma pack(1)` anywhere = packed.
    /// Members alone, without `struct ... { }`, make one structure.
    pub fn parse(src: &str, catalog: Option<&TypeCatalog>) -> Result<Typed, String> {
        let mut text = String::new();
        let mut rest = src;
        while let Some(i) = rest.find("/*") { text.push_str(&rest[..i]); rest = rest[i..].find("*/").map(|j| &rest[i + j + 2..]).unwrap_or(""); }
        text.push_str(rest);
        let mut packed = false;
        let text: String = text.lines().map(|l| l.split("//").next().unwrap_or("")).filter(|l| {
            let t = l.trim_start();
            if t.starts_with("#pragma") && t.replace(' ', "").contains("pack") && t.contains('1') { packed = true; }
            !t.starts_with('#')
        }).collect::<Vec<_>>().join("\n");
        let mut out = Typed::default();
        let mut rest = text.as_str();
        if !rest.contains('{') { let (s, m) = out.members(rest, packed, false, catalog)?; out.push("typed".into(), s, m); return Ok(out); }
        while let Some(open) = rest.find('{') {
            let head: Vec<&str> = rest[..open].split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).collect();
            let union = head.contains(&"union");
            if !union && !head.contains(&"struct") { return Err("Expected struct or union before {".into()); }
            let Some(close) = rest[open..].find('}').map(|c| open + c) else { return Err("A } is missing.".into()) };
            if rest[open + 1..close].contains('{') { return Err("Give a nested structure a name of its own, before the one that uses it.".into()); }
            let after = &rest[close + 1..];
            let semi = after.find(';').unwrap_or(after.len());
            let alias = after[..semi].trim().trim_start_matches('*');
            let named = head.last().filter(|w| !matches!(**w, "struct" | "union" | "typedef")).map(|s| s.to_string());
            let name = if alias.is_empty() || alias.contains('{') { named.clone() } else { Some(alias.to_string()) }.unwrap_or_else(|| format!("typed{}", out.items.len() + 1));
            let (size, m) = out.members(&rest[open + 1..close], packed, union, catalog)?;
            out.push(name.clone(), size, m);
            if let Some(n) = named.filter(|n| *n != name) { out.by_name.insert(n, out.items.len() - 1); }
            rest = after.get(semi + 1..).unwrap_or("");
        }
        Ok(out)
    }

    pub fn last(&self) -> Option<&str> { self.items.last().map(|t| t.0.as_str()) }

    fn push(&mut self, name: String, size: u64, m: Vec<Member>) {
        self.by_name.insert(name.clone(), self.items.len());
        self.items.push((name, size, m));
    }

    fn members(&self, body: &str, packed: bool, union: bool, catalog: Option<&TypeCatalog>) -> Result<(u64, Vec<Member>), String> {
        let types = Types { typed: self, catalog };
        let (mut off, mut size, mut align, mut out) = (0u64, 0u64, 1u64, vec![]);
        for decl in body.split(';').map(str::trim).filter(|d| !d.is_empty()) {
            if decl.contains(':') { return Err(format!("\"{decl}\": bit fields are not supported.")); }
            let mut first_ty = String::new();
            for (i, part) in decl.split(',').map(str::trim).enumerate() {
                let (left, dims) = match part.find('[') { Some(b) => (part[..b].trim(), part[b..].replace(' ', "")), None => (part, String::new()) };
                let at = left.rfind(|c: char| !(c.is_alphanumeric() || c == '_')).map(|p| p + left[p..].chars().next().unwrap().len_utf8()).unwrap_or(0);
                let (ty, name) = (left[..at].trim(), &left[at..]);
                let ty = if i == 0 { first_ty = ty.trim_end_matches('*').trim().into(); ty.to_string() } else { format!("{first_ty}{ty}") };
                if ty.is_empty() || name.is_empty() { return Err(format!("\"{decl}\" is not a member: write a type and a name, such as u32 id")); }
                let n = elements(&dims);
                if n == 0 { return Err(format!("\"{part}\": the array needs a size.")); }
                let (each, al) = match types.find(&ty, 0) {
                    Found::Plain(s, _) => (s, s),
                    Found::Struct(m, Some(s)) => (s, self.align_of(m, &types, 0)),
                    _ => return Err(format!("The type {ty} is not known.")),
                };
                let al = if packed { 1 } else { al.max(1) };
                align = align.max(al);
                if !union { off = off.div_ceil(al).checked_mul(al).ok_or("Too large.")?; }
                let total = each.checked_mul(n).filter(|t| *t <= 1 << 40).ok_or_else(|| format!("\"{part}\" is too large."))?;
                out.push(Member { off: if union { 0 } else { off }, size: Some(total), ty, name: name.into(), dims });
                if union { size = size.max(total); } else { off = off.checked_add(total).ok_or("Too large.")?; size = off; }
            }
        }
        if out.is_empty() { return Err("Type at least one member, such as u32 id;".into()); }
        Ok((size.div_ceil(align) * align, out))
    }

    fn align_of(&self, m: &[Member], types: &Types, depth: usize) -> u64 {
        if depth > 12 { return 1; }
        m.iter().map(|m| match types.find(&m.ty, 0) { Found::Plain(s, _) => s, Found::Struct(i, _) => self.align_of(i, types, depth + 1), Found::Unknown => 1 }).max().unwrap_or(1)
    }
}

/// The value of a field as text; `b` is the structure's bytes. None = past the end of the file.
pub fn value(f: &Field, b: &[u8]) -> Option<String> {
    let b = b.get(f.off as usize..(f.off.checked_add(f.size)?) as usize)?;
    if f.size == 0 { return Some(String::new()); }
    let each = (f.size / f.count.max(1)) as usize;
    if f.kind == Kind::Raw || each == 0 {
        let s = b.iter().take(16).map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
        return Some(if b.len() > 16 { s + " \u{2026}" } else { s });
    }
    if f.kind == Kind::Char {
        let units: Vec<u16> = if each == 2 { b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect() } else { b.iter().map(|b| *b as u16).collect() };
        let end = units.iter().position(|u| *u == 0).unwrap_or(units.len());
        let quote = if f.count == 1 { '\'' } else { '"' };
        let s: String = if each == 2 { String::from_utf16_lossy(&units[..end]) } else { String::from_utf8_lossy(&b[..end]).into_owned() };
        return Some(format!("{quote}{}{quote}", s.chars().take(120).flat_map(|c| if c.is_control() { c.escape_default().collect::<Vec<_>>() } else { vec![c] }).collect::<String>()));
    }
    let one = |c: &[u8]| -> String {
        let mut w = [0u8; 8];
        w[..c.len()].copy_from_slice(c);
        let u = u64::from_le_bytes(w);
        let sh = 64 - 8 * c.len() as u32;
        match f.kind {
            Kind::Float => if c.len() == 4 { f32::from_bits(u as u32).to_string() } else { f64::from_bits(u).to_string() },
            Kind::Int => (((u << sh) as i64) >> sh).to_string(),
            Kind::Bool => if u == 0 { "false".into() } else if u == 1 { "true".into() } else { format!("true ({u})") },
            Kind::Ptr => format!("0x{u:X}"),
            _ => if u < 10 { u.to_string() } else { format!("{u} (0x{u:X})") },
        }
    };
    if f.count == 1 { return Some(one(b)); }
    let s = b.chunks_exact(each).take(8).map(one).collect::<Vec<_>>().join(", ");
    Some(if f.count > 8 { format!("{{{s}, \u{2026}}}") } else { format!("{{{s}}}") })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lay(src: &str) -> Layout {
        let t = Typed::parse(src, None).unwrap();
        Types { typed: &t, catalog: None }.layout(t.last().unwrap()).unwrap()
    }
    fn at(l: &Layout) -> Vec<(String, u64, u64)> { l.fields.iter().map(|f| (f.path.clone(), f.off, f.size)).collect() }

    #[test]
    fn members_are_aligned_like_a_compiler_does_it() {
        let l = lay("struct A { u8 a; u32 b; char *p; short s[3]; };");
        assert_eq!(at(&l), vec![("a".into(), 0, 1), ("b".into(), 4, 4), ("p".into(), 8, 8), ("s".into(), 16, 6)]);
        assert_eq!(l.size, 24);
        let l = lay("#pragma pack(push, 1)\nstruct A { u8 a; u32 b; u64 c; };");
        assert_eq!((l.fields[1].off, l.size), (1, 13));
    }

    #[test]
    fn nested_structures_arrays_unions_and_typedefs() {
        let l = lay("struct P { float x, y; }; // a point\ntypedef struct _B { u8 n; struct P pts[2]; } B;");
        assert_eq!(at(&l), vec![("n".into(), 0, 1), ("pts[0].x".into(), 4, 4), ("pts[0].y".into(), 8, 4), ("pts[1].x".into(), 12, 4), ("pts[1].y".into(), 16, 4)]);
        assert_eq!((l.name.as_str(), l.size), ("B", 20));
        let l = lay("union U { u32 i; float f; u8 b[6]; };");
        assert!(l.fields.iter().all(|f| f.off == 0));
        assert_eq!(l.size, 8);
        assert_eq!(lay("u16 magic; u16 n;").size, 4, "members alone");
    }

    #[test]
    fn what_cannot_be_read_is_said() {
        for (src, why) in [("struct A { foo x; };", "foo is not known"), ("struct A { u32 x : 3; };", "bit fields"), ("struct A { u32; };", "not a member"), ("struct A { u8 x[]; };", "needs a size"), ("struct A { u8 x;", "} is missing"), ("struct A {};", "at least one"), ("struct A { u64 x[0xFFFFFFFFFFFFFFFF]; };", "too large")] {
            let e = Typed::parse(src, None).unwrap_err();
            assert!(e.contains(why), "{src}: {e}");
        }
    }

    #[test]
    fn values() {
        let l = lay("#pragma pack(1)\nstruct A { char m[4]; i16 s; u32 u; float f; bool b; void *p; u16 a[3]; };");
        let mut b = b"PE\0\0".to_vec();
        b.extend((-2i16).to_le_bytes());
        b.extend(300u32.to_le_bytes());
        b.extend(1.5f32.to_le_bytes());
        b.push(1);
        b.extend(0x1234u64.to_le_bytes());
        for v in [1u16, 2, 3] { b.extend(v.to_le_bytes()); }
        let v: Vec<_> = l.fields.iter().map(|f| value(f, &b).unwrap()).collect();
        assert_eq!(v, ["\"PE\"", "-2", "300 (0x12C)", "1.5", "true", "0x1234", "{1, 2, 3}"]);
        assert_eq!(value(&l.fields[6], &b[..b.len() - 1]), None, "past the end");
    }

    #[test]
    fn a_catalog_type_is_laid_out_and_a_self_reference_ends() {
        use crate::model::tables::typecat::TypeInfo;
        let m = |off, ty: &str, name: &str, dims: &str, size| Member { off, size, ty: ty.into(), name: name.into(), dims: dims.into() };
        let t = |name: &str, size, members| TypeInfo { name: name.into(), kind: "struct", size, origin: "imported".into(), orig: String::new(), forward: false, n_funcs: None, members };
        let mut c = TypeCatalog::default();
        c.items = vec![
            t("node", Some(16), Members::Fields(vec![m(0, "node *", "next", "", None), m(8, "id_t", "id", "", None), m(12, "mystery", "x", "", Some(4))])),
            t("id_t", None, Members::Typedef("unsigned int".into())),
            t("loop", Some(8), Members::Fields(vec![m(0, "loop", "me", "", None)])),
        ];
        c.by_name = c.items.iter().enumerate().map(|(i, t)| (t.name.clone(), i)).collect();
        let ty = Types { typed: &Typed::default(), catalog: Some(&c) };
        let l = ty.layout("node").unwrap();
        assert_eq!(at(&l), vec![("next".into(), 0, 8), ("id".into(), 8, 4), ("x".into(), 12, 4)]);
        assert_eq!((l.fields[1].kind, l.fields[2].kind), (Kind::Uint, Kind::Raw));
        assert!(ty.layout("loop").is_ok() && ty.layout("nothing").is_err());
    }
}
