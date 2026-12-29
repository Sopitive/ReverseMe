//! The struct / union / enum editor's model. The user type store is one JSON document (`types <m> user-header
//! --json`, format reverseme-usertypes-1) that `types <m> import <file.json>` replaces losslessly; an edit is a
//! draft of one record, checked here, then written back into a fresh copy of the document (keys the editor does not
//! know survive). Renaming a type rewrites whole-word uses of it in the other records' field types and typedefs.
use serde_json::{json, Value};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DraftKind { Struct, Union, Enum }

impl DraftKind {
    pub fn label(self) -> &'static str { match self { DraftKind::Struct => "struct", DraftKind::Union => "union", DraftKind::Enum => "enum" } }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FieldDraft {
    pub off: String,
    pub ty: String,
    pub name: String,
    /// "8" or "4][2" style: the dimensions without the outer brackets, comma or "][" separated; empty = scalar.
    pub dims: String,
    /// The original JSON of this field (keys the editor does not show are kept).
    pub raw: Option<Value>,
}

#[derive(Clone, Debug)]
pub struct TypeDraft {
    pub kind: DraftKind,
    pub name: String,
    /// The name the record had in the store (None: a new type).
    pub original: Option<String>,
    pub size: String,
    pub fields: Vec<FieldDraft>,
    pub values: Vec<(String, String)>,
    pub raw: Option<Value>,
}

pub fn num(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { u64::from_str_radix(h, 16).ok() } else { t.parse().ok() }
}

fn ident_ok(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_') && c.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == ':' || ch == '$' || ch == '<' || ch == '>' || ch == ',' || ch == ' ' || ch == '*')
}

impl TypeDraft {
    pub fn new(kind: DraftKind) -> TypeDraft {
        TypeDraft { kind, name: String::new(), original: None, size: if kind == DraftKind::Enum { String::new() } else { "0x8".into() }, fields: vec![], values: vec![], raw: None }
    }

    /// From a store record (`structs[i]` / `enums[i]`).
    pub fn from_record(v: &Value, is_enum: bool) -> TypeDraft {
        let name = v["name"].as_str().unwrap_or("").to_string();
        if is_enum {
            let values = v["values"].as_array().map(|a| a.iter().map(|x| (x["n"].as_str().unwrap_or("").to_string(), match &x["v"] { Value::Number(n) => n.to_string(), Value::String(s) => s.clone(), _ => String::new() })).collect()).unwrap_or_default();
            return TypeDraft { kind: DraftKind::Enum, name: name.clone(), original: Some(name), size: String::new(), fields: vec![], values, raw: Some(v.clone()) };
        }
        let fields = v["fields"].as_array().map(|a| a.iter().map(|f| FieldDraft {
            off: format!("0x{:X}", f["off"].as_u64().unwrap_or(0)),
            ty: f["type"].as_str().unwrap_or("").to_string(),
            name: f["name"].as_str().unwrap_or("").to_string(),
            dims: f["dims"].as_array().map(|d| d.iter().filter_map(|x| x.as_u64()).map(|x| x.to_string()).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
            raw: Some(f.clone()),
        }).collect()).unwrap_or_default();
        TypeDraft {
            kind: if v["union"].as_bool().unwrap_or(false) { DraftKind::Union } else { DraftKind::Struct },
            name: name.clone(), original: Some(name), size: format!("0x{:X}", v["size"].as_u64().unwrap_or(0)), fields, values: vec![], raw: Some(v.clone()),
        }
    }

    /// Problems that stop a save (empty: fine). Warnings that do not are in `warnings`.
    pub fn errors(&self) -> Vec<String> {
        let mut e = vec![];
        if !ident_ok(self.name.trim()) { e.push("the type needs a name (letters, digits, _)".into()); }
        match self.kind {
            DraftKind::Enum => {
                let mut seen = std::collections::HashSet::new();
                for (i, (n, v)) in self.values.iter().enumerate() {
                    if !ident_ok(n.trim()) { e.push(format!("value {}: needs a name", i + 1)); }
                    if v.trim().parse::<i64>().is_err() && num(v).is_none() { e.push(format!("{}: the value '{}' is not a number", n, v)); }
                    if !seen.insert(n.trim().to_string()) { e.push(format!("{}: named twice", n)); }
                }
            }
            _ => {
                if num(&self.size).is_none() { e.push(format!("size '{}' is not a number", self.size)); }
                let mut seen = std::collections::HashSet::new();
                for (i, f) in self.fields.iter().enumerate() {
                    let who = if f.name.trim().is_empty() { format!("field {}", i + 1) } else { f.name.trim().to_string() };
                    if num(&f.off).is_none() { e.push(format!("{}: offset '{}' is not a number", who, f.off)); }
                    if f.ty.trim().is_empty() { e.push(format!("{}: needs a type", who)); }
                    if !ident_ok(f.name.trim()) { e.push(format!("{}: needs a name", who)); }
                    if !f.dims.trim().is_empty() && dims(&f.dims).is_none() { e.push(format!("{}: dimensions '{}' are not numbers", who, f.dims)); }
                    if !seen.insert(f.name.trim().to_string()) { e.push(format!("{}: named twice", who)); }
                }
            }
        }
        e
    }

    /// Fields sorted by offset (what the store keeps).
    pub fn sort(&mut self) { self.fields.sort_by_key(|f| num(&f.off).unwrap_or(u64::MAX)); }

    pub fn to_record(&self) -> Value {
        let mut r = self.raw.clone().filter(|v| v.is_object()).unwrap_or_else(|| json!({}));
        r["name"] = json!(self.name.trim());
        if self.kind == DraftKind::Enum {
            r["values"] = Value::Array(self.values.iter().map(|(n, v)| json!({ "n": n.trim(), "v": v.trim().parse::<i64>().ok().or_else(|| num(v).map(|x| x as i64)).unwrap_or(0) })).collect());
            return r;
        }
        r["size"] = json!(num(&self.size).unwrap_or(0));
        r["union"] = json!(self.kind == DraftKind::Union);
        if r.get("defined").is_none() { r["defined"] = json!(true); }
        let mut fs: Vec<&FieldDraft> = self.fields.iter().collect();
        fs.sort_by_key(|f| num(&f.off).unwrap_or(u64::MAX));
        r["fields"] = Value::Array(fs.iter().map(|f| {
            let mut o = f.raw.clone().filter(|v| v.is_object()).unwrap_or_else(|| json!({}));
            o["name"] = json!(f.name.trim());
            o["off"] = json!(num(&f.off).unwrap_or(0));
            o["type"] = json!(f.ty.trim());
            match dims(&f.dims) { Some(d) if !d.is_empty() => { o["dims"] = json!(d); } _ => { if let Some(m) = o.as_object_mut() { m.remove("dims"); } } }
            o
        }).collect());
        r
    }
}

fn dims(s: &str) -> Option<Vec<u64>> {
    let parts: Vec<&str> = s.split(|c| c == ',' || c == '[' || c == ']').map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
    parts.iter().map(|p| num(p)).collect()
}

/// Replace whole-word `old` with `new` in a C type string ("struct old *" -> "struct new *", "old_x" untouched).
pub fn rename_in(ty: &str, old: &str, new: &str) -> String {
    let b = ty.as_bytes();
    let w = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut out = String::new();
    let mut i = 0;
    while i < ty.len() {
        if ty[i..].starts_with(old) && (i == 0 || !w(b[i - 1])) && (i + old.len() == ty.len() || !w(b[i + old.len()])) {
            out += new;
            i += old.len();
        } else {
            let ch = ty[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// What a save does to the store document: replace (or add) the draft's record; a rename also renames its uses.
/// Returns how many other records' types were rewritten.
pub fn apply(doc: &mut Value, d: &TypeDraft) -> Result<usize, String> {
    let list = if d.kind == DraftKind::Enum { "enums" } else { "structs" };
    if !doc[list].is_array() { doc[list] = json!([]); }
    let new_name = d.name.trim().to_string();
    // a name already taken by another record of this list
    let clash = doc[list].as_array().unwrap().iter().any(|r| r["name"].as_str() == Some(new_name.as_str()) && d.original.as_deref() != Some(new_name.as_str()));
    if clash { return Err(format!("there is already a {} named {}", if d.kind == DraftKind::Enum { "enum" } else { "struct / union" }, new_name)); }
    let rec = d.to_record();
    let arr = doc[list].as_array_mut().unwrap();
    match d.original.as_ref().and_then(|o| arr.iter().position(|r| r["name"].as_str() == Some(o.as_str()))) {
        Some(i) => arr[i] = rec,
        None => arr.push(rec),
    }
    let mut renamed = 0;
    if let Some(old) = d.original.as_ref().filter(|o| **o != new_name) {
        for s in doc["structs"].as_array_mut().into_iter().flatten() {
            for f in s["fields"].as_array_mut().into_iter().flatten() {
                if let Some(t) = f["type"].as_str() { let n = rename_in(t, old, &new_name); if n != t { f["type"] = json!(n); renamed += 1; } }
            }
        }
        for t in doc["typedefs"].as_array_mut().into_iter().flatten() {
            if let Some(ty) = t["type"].as_str() { let n = rename_in(ty, old, &new_name); if n != ty { t["type"] = json!(n); renamed += 1; } }
        }
    }
    Ok(renamed)
}

/// Remove a record. Returns how many other records still mention it (left as they are: they print as a forward
/// declaration).
pub fn delete(doc: &mut Value, name: &str, is_enum: bool) -> usize {
    let list = if is_enum { "enums" } else { "structs" };
    if let Some(a) = doc[list].as_array_mut() { a.retain(|r| r["name"].as_str() != Some(name)); }
    let mut uses = 0;
    for s in doc["structs"].as_array().into_iter().flatten() {
        for f in s["fields"].as_array().into_iter().flatten() {
            if f["type"].as_str().map(|t| rename_in(t, name, "\u{1}") != t).unwrap_or(false) { uses += 1; }
        }
    }
    uses
}

/// The store document for a module with no user types yet.
pub fn empty_doc() -> Value {
    json!({ "format": "reverseme-usertypes-1", "source": "", "structs": [], "enums": [], "typedefs": [], "aliases": [], "asserts": [], "vmethods": [] })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Value {
        json!({ "format": "reverseme-usertypes-1", "structs": [
            { "name": "s_a", "size": 16, "union": false, "defined": true, "orig": "A", "fields": [
                { "name": "x", "off": 0, "type": "uint32_t" }, { "name": "buf", "off": 4, "type": "uint8_t", "dims": [8] } ] },
            { "name": "s_b", "size": 8, "union": false, "defined": true, "fields": [ { "name": "pa", "off": 0, "type": "struct s_a *" }, { "name": "q", "off": 4, "type": "s_ab" } ] } ],
          "enums": [ { "name": "e_k", "values": [ { "n": "K0", "v": 0 }, { "n": "K1", "v": -1 } ] } ],
          "typedefs": [ { "name": "s_a_t", "type": "s_a" } ] })
    }

    #[test]
    fn round_trip_keeps_unknown_keys() {
        let d = doc();
        let t = TypeDraft::from_record(&d["structs"][0], false);
        assert_eq!(t.fields[1].dims, "8");
        assert!(t.errors().is_empty());
        assert_eq!(t.to_record(), d["structs"][0], "an untouched draft writes the record back exactly");
        let e = TypeDraft::from_record(&d["enums"][0], true);
        assert_eq!(e.to_record(), d["enums"][0]);
    }

    #[test]
    fn edit_rename_and_uses() {
        let mut d = doc();
        let mut t = TypeDraft::from_record(&d["structs"][0], false);
        t.name = "s_alpha".into();
        t.fields.push(FieldDraft { off: "0xC".into(), ty: "float".into(), name: "f".into(), ..Default::default() });
        let n = apply(&mut d, &t).unwrap();
        assert_eq!(n, 2, "the pointer field and the typedef are renamed, s_ab is not");
        assert_eq!(d["structs"][1]["fields"][0]["type"], "struct s_alpha *");
        assert_eq!(d["structs"][1]["fields"][1]["type"], "s_ab");
        assert_eq!(d["typedefs"][0]["type"], "s_alpha");
        assert_eq!(d["structs"][0]["fields"][2]["off"], 12);
        assert_eq!(d["structs"][0]["orig"], "A", "keys the editor does not show survive");
    }

    #[test]
    fn checks() {
        let mut t = TypeDraft::new(DraftKind::Struct);
        assert!(!t.errors().is_empty(), "no name");
        t.name = "s_new".into();
        t.fields.push(FieldDraft { off: "zz".into(), ty: "int".into(), name: "a".into(), ..Default::default() });
        t.fields.push(FieldDraft { off: "4".into(), ty: "".into(), name: "a".into(), ..Default::default() });
        let e = t.errors().join(" | ");
        assert!(e.contains("offset 'zz'") && e.contains("needs a type") && e.contains("named twice"), "{e}");
        let mut d = doc();
        t.fields.clear();
        t.name = "s_a".into();
        assert!(apply(&mut d, &t).is_err(), "a new type cannot take an existing name");
        assert_eq!(delete(&mut d, "s_a", false), 1);
        assert_eq!(d["structs"].as_array().unwrap().len(), 1);
    }
}
