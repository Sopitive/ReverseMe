//! The module-wide class list and the function -> class map (`classes <m> --members --functions --json`).
use crate::util::jnum;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
pub struct ClassRow {
    pub name: String,
    pub kind: String,
    pub source: String,
    pub conf: String,
    pub user: bool,
    /// Primary vtable RVA (0 = none).
    pub vtable: u64,
    pub size: u64,
    pub members: u32,
    pub virt: u32,
    pub ctors: u32,
    pub dtors: u32,
    pub derived: u32,
    pub bases: Vec<String>,
}

/// The primary class membership of one function.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FnClass {
    pub class: usize,
    pub role: String,
    pub slot: i32,
    pub user: bool,
    pub conf: String,
    pub source: String,
}

#[derive(Clone, Debug, Default)]
pub struct ClassIndex {
    pub classes: Vec<ClassRow>,
    pub by_name: HashMap<String, usize>,
    pub fns: HashMap<u64, FnClass>,
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

impl ClassIndex {
    pub fn parse(v: &Value) -> ClassIndex {
        let mut ix = ClassIndex::default();
        for c in v["classes"].as_array().cloned().unwrap_or_default() {
            let row = ClassRow {
                name: s(&c, "name"),
                kind: s(&c, "kind"),
                source: s(&c, "source"),
                conf: s(&c, "confidence"),
                user: c["user"].as_bool().unwrap_or(false),
                vtable: jnum(&c["primary_vtable"]).unwrap_or(0),
                size: jnum(&c["size"]).unwrap_or(0),
                members: jnum(&c["members"]).unwrap_or(0) as u32,
                virt: jnum(&c["virtual"]).unwrap_or(0) as u32,
                ctors: jnum(&c["ctors"]).unwrap_or(0) as u32,
                dtors: jnum(&c["dtors"]).unwrap_or(0) as u32,
                derived: jnum(&c["derived"]).unwrap_or(0) as u32,
                bases: c["bases"].as_array().map(|a| a.iter().filter_map(|b| b.as_str().map(String::from)).collect()).unwrap_or_default(),
            };
            ix.by_name.insert(row.name.clone(), ix.classes.len());
            ix.classes.push(row);
        }
        for f in v["functions"].as_array().cloned().unwrap_or_default() {
            let (Some(rva), Some(c)) = (jnum(&f["fn"]), jnum(&f["c"])) else { continue };
            if (c as usize) >= ix.classes.len() {
                continue;
            }
            ix.fns.insert(rva, FnClass { class: c as usize, role: s(&f, "r"), slot: f["s"].as_i64().unwrap_or(-1) as i32, user: f["u"].as_i64().unwrap_or(0) != 0, conf: s(&f, "q"), source: s(&f, "o") });
        }
        ix
    }

    pub fn class_of(&self, rva: u64) -> Option<(&ClassRow, &FnClass)> {
        let f = self.fns.get(&rva)?;
        Some((&self.classes[f.class], f))
    }

    pub fn get(&self, name: &str) -> Option<&ClassRow> {
        self.by_name.get(name).map(|&i| &self.classes[i])
    }

    /// Type-ahead: classes whose name contains `text` (prefix matches first, then user classes, then shorter names).
    pub fn suggest(&self, text: &str, limit: usize) -> Vec<&ClassRow> {
        let t = text.trim().to_lowercase();
        let mut v: Vec<&ClassRow> = self.classes.iter().filter(|c| t.is_empty() || c.name.to_lowercase().contains(&t)).collect();
        v.sort_by_key(|c| (!c.name.to_lowercase().starts_with(&t), !c.user, c.name.len(), c.name.clone()));
        v.truncate(limit);
        v
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SourceChip {
    #[default]
    All,
    Rtti,
    Found,
    Named,
    User,
}

impl SourceChip {
    pub const ALL: [SourceChip; 5] = [SourceChip::All, SourceChip::Rtti, SourceChip::Found, SourceChip::Named, SourceChip::User];
    pub fn title(self) -> &'static str {
        match self {
            SourceChip::All => "All",
            SourceChip::Rtti => "RTTI",
            SourceChip::Found => "Found by constructor",
            SourceChip::Named => "From names",
            SourceChip::User => "Yours",
        }
    }
    pub fn matches(self, c: &ClassRow) -> bool {
        match self {
            SourceChip::All => true,
            SourceChip::Rtti => c.source == "rtti",
            SourceChip::Found => c.source == "ctor-scan",
            SourceChip::Named => c.source == "name" || c.source == "prefix",
            SourceChip::User => c.user || c.source == "user" || c.source == "import",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ClassSort {
    #[default]
    Name,
    Members,
    Virtuals,
    Derived,
    Source,
}

#[derive(Clone, Debug, Default)]
pub struct ListFilter {
    pub text: String,
    pub source: SourceChip,
    pub has_ctor: bool,
    pub has_virtual: bool,
    pub sort: ClassSort,
    pub desc: bool,
}

impl ClassIndex {
    /// Indices into `classes`, filtered and sorted.
    pub fn visible(&self, f: &ListFilter) -> Vec<usize> {
        let t = f.text.trim().to_lowercase();
        let mut v: Vec<usize> = (0..self.classes.len())
            .filter(|&i| {
                let c = &self.classes[i];
                (t.is_empty() || c.name.to_lowercase().contains(&t)) && f.source.matches(c) && (!f.has_ctor || c.ctors > 0) && (!f.has_virtual || c.virt > 0)
            })
            .collect();
        let key = |i: &usize| {
            let c = &self.classes[*i];
            match f.sort {
                // names that start with a symbol (anonymous-namespace and template mangling) go after the readable ones
                ClassSort::Name => (c.name.chars().next().map(|ch| !ch.is_alphabetic() && ch != '_').unwrap_or(true) as u64, c.name.to_lowercase()),
                ClassSort::Members => (c.members as u64, c.name.to_lowercase()),
                ClassSort::Virtuals => (c.virt as u64, c.name.to_lowercase()),
                ClassSort::Derived => (c.derived as u64, c.name.to_lowercase()),
                ClassSort::Source => (0, format!("{}{}", c.source, c.name.to_lowercase())),
            }
        };
        v.sort_by_key(key);
        if f.desc {
            v.reverse();
        }
        v
    }
}
