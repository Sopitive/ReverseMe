//! The Types tab's catalog: every struct / union / enum / typedef the module knows, from BOTH the
//! analysis (SQL `types` + `fields`, origin inferred / rtti) and the user type store (what an IDA /
//! Ghidra / PDB import wrote: `types <m> user-header --json`). One row per type; each row's members
//! are kept here so selecting it shows them without another CLI call.
use super::Table;
use crate::rm::{Backend, Cancel, RmError};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub off: u64,
    pub size: Option<u64>,
    pub ty: String,
    pub name: String,
    /// Array dimensions as written after the name ("[8]", "[4][2]"), empty for a scalar.
    pub dims: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EnumValue {
    pub name: String,
    /// The value as the store wrote it (decimal; may be negative or wider than 32 bits).
    pub value: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Members {
    Fields(Vec<Member>),
    Enum(Vec<EnumValue>),
    Typedef(String),
}

#[derive(Clone, Debug)]
pub struct TypeInfo {
    pub name: String,
    /// struct / union / enum / typedef.
    pub kind: &'static str,
    pub size: Option<u64>,
    /// "imported" for the user type store, otherwise the analysis's own origin (inferred, rtti, ...).
    pub origin: String,
    /// The name the source database used when it differs (an anonymous member type: `A::$2AAD...`).
    pub orig: String,
    /// Declared only (no layout in the import).
    pub forward: bool,
    pub n_funcs: Option<u64>,
    pub members: Members,
}

impl TypeInfo {
    pub fn n_members(&self) -> usize {
        match &self.members {
            Members::Fields(f) => f.len(),
            Members::Enum(v) => v.len(),
            Members::Typedef(_) => 0,
        }
    }

    /// A C declaration of this type (for copying into a header).
    pub fn to_c(&self) -> String {
        match &self.members {
            Members::Typedef(t) => format!("typedef {} {};\n", t, self.name),
            Members::Enum(v) => {
                let mut s = format!("enum {}\n{{\n", self.name);
                for e in v {
                    s.push_str(&format!("    {} = {},\n", e.name, e.value));
                }
                s.push_str("};\n");
                s
            }
            Members::Fields(f) => {
                if self.forward {
                    return format!("{} {};\n", self.kind, self.name);
                }
                let mut s = String::new();
                if let Some(sz) = self.size {
                    s.push_str(&format!("// size 0x{:X}, {}\n", sz, self.origin));
                }
                s.push_str(&format!("{} {}\n{{\n", self.kind, self.name));
                for m in f {
                    s.push_str(&format!("    {} {}{}; // +0x{:X}\n", m.ty, m.name, m.dims, m.off));
                }
                s.push_str("};\n");
                s
            }
        }
    }
}

/// Everything behind the Types table; row `i` of the table is `items[i]`.
#[derive(Default)]
pub struct TypeCatalog {
    pub items: Vec<TypeInfo>,
    pub by_name: HashMap<String, usize>,
    /// Shown above the table (e.g. why imported types are missing).
    pub note: String,
}

impl std::fmt::Debug for TypeCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TypeCatalog({} types)", self.items.len())
    }
}

impl TypeCatalog {
    /// The catalog type a member's C type names (`foo *`, `const foo[4]`, `struct foo` -> foo).
    pub fn lookup(&self, ctype: &str) -> Option<usize> {
        base_type_name(ctype).and_then(|n| self.by_name.get(n).copied())
    }

    pub fn table(self) -> Table {
        let cols = ["name", "kind", "size", "origin", "members", "n_funcs"].iter().map(|s| s.to_string()).collect();
        let rows = self
            .items
            .iter()
            .map(|t| {
                vec![
                    t.name.clone(),
                    t.kind.to_string(),
                    t.size.map(|s| s.to_string()).unwrap_or_default(),
                    t.origin.clone(),
                    if matches!(t.members, Members::Typedef(_)) { String::new() } else { t.n_members().to_string() },
                    t.n_funcs.map(|s| s.to_string()).unwrap_or_default(),
                ]
            })
            .collect();
        Table { cols, rows, addr_col: None, types: Some(Arc::new(self)) }
    }
}

/// The identifier a C type expression is built on, skipping qualifiers, tags, pointers and arrays.
pub fn base_type_name(ctype: &str) -> Option<&str> {
    let head = ctype.split(['*', '&', '[', '(']).next().unwrap_or("");
    head.split_whitespace().filter(|w| !matches!(*w, "const" | "volatile" | "struct" | "union" | "enum" | "class" | "unsigned" | "signed")).last()
}

// ---- loading ------------------------------------------------------------------------------------

/// A SQL cell that may come back as a number or as a "0x.." / decimal string.
#[derive(Deserialize, Clone, Debug)]
#[serde(untagged)]
enum Cell {
    N(serde_json::Number),
    S(String),
}

fn num(c: &Option<Cell>) -> Option<u64> {
    match c {
        Some(Cell::N(n)) => n.as_u64().or_else(|| n.as_i64().map(|v| v as u64)),
        Some(Cell::S(s)) => crate::util::parse_num(s),
        None => None,
    }
}

fn text(c: &Option<Cell>) -> String {
    match c {
        Some(Cell::N(n)) => n.to_string(),
        Some(Cell::S(s)) => s.clone(),
        None => String::new(),
    }
}

#[derive(Deserialize)]
struct SqlType {
    name: Option<Cell>,
    size: Option<Cell>,
    origin: Option<Cell>,
    n_funcs: Option<Cell>,
}

#[derive(Deserialize)]
struct SqlField {
    #[serde(rename = "type")]
    ty: Option<Cell>,
    offset: Option<Cell>,
    size: Option<Cell>,
    name: Option<Cell>,
    ctype: Option<Cell>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct UserTypes {
    structs: Vec<UStruct>,
    enums: Vec<UEnum>,
    typedefs: Vec<UTypedef>,
}

#[derive(Deserialize)]
struct UStruct {
    name: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    union: bool,
    #[serde(default = "yes")]
    defined: bool,
    #[serde(default)]
    orig: String,
    #[serde(default)]
    fields: Vec<UField>,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
struct UField {
    #[serde(default)]
    name: String,
    #[serde(default)]
    off: u64,
    #[serde(default, rename = "type")]
    ty: String,
    #[serde(default)]
    dims: Vec<u64>,
}

#[derive(Deserialize)]
struct UEnum {
    name: String,
    #[serde(default)]
    values: Vec<UEnumValue>,
}

#[derive(Deserialize)]
struct UEnumValue {
    #[serde(default)]
    n: String,
    #[serde(default)]
    v: Option<serde_json::Number>,
}

#[derive(Deserialize)]
struct UTypedef {
    name: String,
    #[serde(default, rename = "type")]
    ty: String,
}

/// Typed parse of a CLI's JSON stdout (skipping any banner before the first bracket). Typed, not
/// `serde_json::Value`: the fields table is ~200k rows / 20 MB on a big module.
fn parse<T: for<'de> Deserialize<'de>>(what: &str, out: &str) -> Result<T, RmError> {
    let start = out.find(['[', '{']).unwrap_or(0);
    serde_json::from_str(&out[start..]).map_err(|e| RmError::new(what, format!("unexpected output (not JSON): {e}")).with_detail(out.chars().take(2000).collect::<String>()))
}

fn sql<T: for<'de> Deserialize<'de>>(be: &Backend, m: &str, q: &str, c: &Cancel) -> Result<Vec<T>, RmError> {
    let out = be.cli(&["sql", m, q, "--json"], c)?;
    if out.trim().is_empty() {
        return Ok(vec![]);
    }
    parse(&format!("reverseme sql {m} {q}"), &out)
}

/// Load the whole catalog (worker thread). The user store and the analysis are read in parallel.
pub fn load(be: &Backend, m: &str, c: &Cancel) -> Result<Table, RmError> {
    let (user, analysis) = std::thread::scope(|s| {
        let u = s.spawn(|| -> Result<UserTypes, RmError> {
            let out = be.cli(&["types", m, "user-header", "--json"], c)?;
            parse(&format!("reverseme types {m} user-header --json"), &out)
        });
        let a = (|| -> Result<(Vec<SqlType>, Vec<SqlField>), RmError> {
            let t = sql::<SqlType>(be, m, "SELECT name, size, origin, n_funcs FROM types", c)?;
            let f = sql::<SqlField>(be, m, "SELECT type, offset, size, name, ctype FROM fields ORDER BY type, offset", c)?;
            Ok((t, f))
        })();
        (u.join().unwrap_or_else(|_| Err(RmError::new("types user-header", "reader thread panicked"))), a)
    });
    let (types, fields) = analysis?;
    if c.is_cancelled() {
        return Err(RmError::cancelled("types"));
    }
    let (user, note) = match user {
        Ok(u) => (u, String::new()),
        Err(e) => (UserTypes::default(), format!("Imported types could not be read: {}", e.message)),
    };
    Ok(build(types, fields, user, note).table())
}

fn build(types: Vec<SqlType>, fields: Vec<SqlField>, user: UserTypes, note: String) -> TypeCatalog {
    let mut by_type: HashMap<String, Vec<Member>> = HashMap::new();
    for f in fields {
        let t = text(&f.ty);
        if t.is_empty() {
            continue;
        }
        let ctype = text(&f.ctype);
        // the analysis writes an array as `uint8_t[8]`; show it C-style as `uint8_t Data4[8]`
        let (ty, dims) = match ctype.find('[') {
            Some(i) if !ctype.contains('(') => (ctype[..i].trim_end().to_string(), ctype[i..].to_string()),
            _ => (ctype, String::new()),
        };
        by_type.entry(t).or_default().push(Member { off: num(&f.offset).unwrap_or(0), size: num(&f.size), ty, name: text(&f.name), dims });
    }
    let mut cat = TypeCatalog { note, ..Default::default() };
    let mut sql_funcs: HashMap<String, Option<u64>> = HashMap::new();
    let mut sql_user: Vec<SqlType> = vec![];
    for t in types {
        let name = text(&t.name);
        if name.is_empty() {
            continue;
        }
        let origin = text(&t.origin);
        if origin == "user" {
            sql_funcs.insert(name, num(&t.n_funcs));
            sql_user.push(t);
            continue;
        }
        let members = Members::Fields(by_type.get(&name).cloned().unwrap_or_default());
        cat.items.push(TypeInfo { name, kind: "struct", size: num(&t.size), origin, orig: String::new(), forward: false, n_funcs: num(&t.n_funcs), members });
    }
    // imported structs: the import's own members (the analysis's `fields` rows for a user type also
    // carry what decompiling observed on top of it), with each member's size borrowed from the analysis
    let mut seen: std::collections::HashSet<String> = Default::default();
    for s in user.structs {
        let sizes: HashMap<(u64, &str), Option<u64>> = by_type.get(&s.name).map(|v| v.iter().map(|m| ((m.off, m.name.as_str()), m.size)).collect()).unwrap_or_default();
        let members = s
            .fields
            .iter()
            .map(|f| Member {
                off: f.off,
                size: sizes.get(&(f.off, f.name.as_str())).copied().flatten(),
                ty: f.ty.clone(),
                name: f.name.clone(),
                dims: f.dims.iter().map(|d| format!("[{d}]")).collect(),
            })
            .collect();
        seen.insert(s.name.clone());
        let n_funcs = sql_funcs.get(&s.name).copied().flatten();
        cat.items.push(TypeInfo {
            kind: if s.union { "union" } else { "struct" },
            size: if s.defined { s.size } else { None },
            origin: "imported".into(),
            orig: if s.orig != s.name { s.orig } else { String::new() },
            forward: !s.defined,
            n_funcs,
            members: Members::Fields(members),
            name: s.name,
        });
    }
    // a user type the header did not carry (should not happen; keep it visible rather than drop it)
    for t in sql_user {
        let name = text(&t.name);
        if seen.contains(&name) {
            continue;
        }
        let members = Members::Fields(by_type.get(&name).cloned().unwrap_or_default());
        cat.items.push(TypeInfo { name, kind: "struct", size: num(&t.size), origin: "imported".into(), orig: String::new(), forward: false, n_funcs: num(&t.n_funcs), members });
    }
    for e in user.enums {
        let values = e.values.into_iter().map(|v| EnumValue { name: v.n, value: v.v.map(|n| n.to_string()).unwrap_or_default() }).collect();
        cat.items.push(TypeInfo { name: e.name, kind: "enum", size: None, origin: "imported".into(), orig: String::new(), forward: false, n_funcs: None, members: Members::Enum(values) });
    }
    for t in user.typedefs {
        cat.items.push(TypeInfo { name: t.name, kind: "typedef", size: None, origin: "imported".into(), orig: String::new(), forward: false, n_funcs: None, members: Members::Typedef(t.ty) });
    }
    // a typedef of a known struct gets its size
    let sizes: HashMap<String, u64> = cat.items.iter().filter_map(|t| t.size.map(|s| (t.name.clone(), s))).collect();
    for t in cat.items.iter_mut() {
        if let Members::Typedef(target) = &t.members {
            if !target.contains('*') {
                t.size = base_type_name(target).and_then(|n| sizes.get(n).copied());
            }
        }
    }
    for (i, t) in cat.items.iter().enumerate() {
        // first wins: a struct and a same-named typedef (`typedef struct X X;`) link to the struct
        cat.by_name.entry(t.name.clone()).or_insert(i);
    }
    cat
}

// ---- the Info panel: an annotation note's imported lines -----------------------------------------

/// One `[import:<source>] <kind>: <text>` record from a function's note.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportedLine {
    pub kind: String,
    pub text: String,
}

/// Split a note into the import's records (prototype, comments, ...) and the user's own text.
/// A record runs until the next `[import:` line (IDA comments span several lines). The same record
/// written by two importers (`[import:ida]` and the native reader) shows once.
pub fn imported_lines(note: &str) -> (Vec<ImportedLine>, String) {
    let mut out: Vec<ImportedLine> = vec![];
    let mut own = String::new();
    let mut in_import = false;
    for line in note.lines() {
        if let Some(rest) = line.strip_prefix("[import:") {
            in_import = true;
            let body = rest.split_once(']').map(|(_, b)| b.trim_start()).unwrap_or(rest);
            let (kind, text) = match body.split_once(": ") {
                Some((k, t)) if k.len() < 40 => (k.to_string(), t.to_string()),
                _ => ("note".to_string(), body.to_string()),
            };
            out.push(ImportedLine { kind, text });
        } else if in_import {
            if let Some(last) = out.last_mut() {
                last.text.push('\n');
                last.text.push_str(line.trim_start());
            }
        } else {
            if !own.is_empty() {
                own.push('\n');
            }
            own.push_str(line);
        }
    }
    let mut dedup: Vec<ImportedLine> = vec![];
    for l in out {
        if !dedup.contains(&l) {
            dedup.push(l);
        }
    }
    (dedup, own)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(s: &str) -> Option<Cell> {
        Some(Cell::S(s.into()))
    }
    fn n(v: u64) -> Option<Cell> {
        Some(Cell::N(v.into()))
    }

    #[test]
    fn base_names() {
        assert_eq!(base_type_name("const foo *"), Some("foo"));
        assert_eq!(base_type_name("struct bar[4]"), Some("bar"));
        assert_eq!(base_type_name("uint32_t"), Some("uint32_t"));
        assert_eq!(base_type_name("void (*)(int)"), Some("void"));
    }

    #[test]
    fn merges_analysis_and_import() {
        let types = vec![
            SqlType { name: cell("_GUID"), size: n(16), origin: cell("user"), n_funcs: None },
            SqlType { name: cell("t_g_1"), size: n(8), origin: cell("inferred"), n_funcs: n(3) },
        ];
        let fields = vec![
            SqlField { ty: cell("_GUID"), offset: n(0), size: n(4), name: cell("Data1"), ctype: cell("uint32_t") },
            SqlField { ty: cell("_GUID"), offset: n(8), size: n(1), name: cell("field_8"), ctype: cell("_DWORD") },
            SqlField { ty: cell("t_g_1"), offset: n(0), size: n(8), name: cell("field_0"), ctype: cell("uint8_t[8]") },
        ];
        let user: UserTypes = serde_json::from_str(
            r#"{"structs":[{"name":"_GUID","size":16,"union":false,"defined":true,"fields":[{"name":"Data1","off":0,"type":"uint32_t"},{"name":"Data4","off":8,"type":"uint8_t","dims":[8]}]},
               {"name":"U","size":8,"union":true,"defined":true,"fields":[{"name":"a","off":0,"type":"_GUID *"}]}],
               "enums":[{"name":"E","values":[{"n":"A","v":0},{"n":"B","v":-2147483648}]}],
               "typedefs":[{"name":"GUID","type":"_GUID"}]}"#,
        )
        .unwrap();
        let cat = build(types, fields, user, String::new());
        let get = |n: &str| &cat.items[cat.by_name[n]];
        assert_eq!(get("t_g_1").origin, "inferred");
        assert_eq!(get("t_g_1").members, Members::Fields(vec![Member { off: 0, size: Some(8), ty: "uint8_t".into(), name: "field_0".into(), dims: "[8]".into() }]));
        let g = get("_GUID");
        assert_eq!((g.origin.as_str(), g.kind), ("imported", "struct"));
        // the import's members (not the analysis's field_8), with the analysis's size where it has one
        let Members::Fields(f) = &g.members else { panic!() };
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].size, f[1].name.as_str(), f[1].dims.as_str(), f[1].size), (Some(4), "Data4", "[8]", None));
        assert_eq!(get("U").kind, "union");
        assert_eq!(cat.lookup("_GUID *"), Some(cat.by_name["_GUID"]));
        assert_eq!(get("E").members, Members::Enum(vec![EnumValue { name: "A".into(), value: "0".into() }, EnumValue { name: "B".into(), value: "-2147483648".into() }]));
        assert_eq!((get("GUID").kind, get("GUID").size), ("typedef", Some(16)));
        let t = cat.table();
        assert_eq!(t.rows.len(), 5);
        assert_eq!(t.cols, vec!["name", "kind", "size", "origin", "members", "n_funcs"]);
        assert!(t.rows.iter().any(|r| r[0] == "E" && r[1] == "enum" && r[3] == "imported" && r[4] == "2"));
    }

    #[test]
    fn note_import_records() {
        let note = "[import:ida] anterior comment: ; File Name : x.dll\n  ; Format : PE\n[import:ReverseMe native IDB reader] comment: Line\n[import:ida] comment: Line\n[import:ReverseMe native IDB reader] proto: __int64 __fastcall sub(__int64, void *)";
        let (l, own) = imported_lines(note);
        assert_eq!(own, "");
        assert_eq!(l.len(), 3);
        assert_eq!(l[0], ImportedLine { kind: "anterior comment".into(), text: "; File Name : x.dll\n; Format : PE".into() });
        assert_eq!(l[2].kind, "proto");
        let (l, own) = imported_lines("my own note\nsecond line");
        assert!(l.is_empty());
        assert_eq!(own, "my own note\nsecond line");
    }
}
