//! One class in full: header, members, hierarchy, layout (`class <m> <C> --methods --tree --json`).
use crate::util::jnum;
use serde_json::Value;

#[derive(Clone, Debug, Default)]
pub struct MemberRow {
    pub rva: u64,
    pub va: u64,
    pub name: String,
    pub size: u64,
    pub role: String,
    pub slot: i32,
    pub vtable: u64,
    pub source: String,
    pub conf: String,
    pub user: bool,
    pub shadowed: bool,
    /// "override", "new" or "" (virtual slots only).
    pub mark: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Default)]
pub struct TreeNode {
    pub name: String,
    pub derived: Vec<TreeNode>,
}

#[derive(Clone, Debug, Default)]
pub struct FieldRow {
    pub offset: u64,
    pub size: u32,
    pub reads: u32,
    pub writes: u32,
    pub addr: u32,
    /// (function rva, kinds "rw", owning class)
    pub accessors: Vec<(u64, String, String)>,
}

#[derive(Clone, Debug, Default)]
pub struct ClassDetail {
    pub name: String,
    pub kind: String,
    pub source: String,
    pub conf: String,
    pub user: bool,
    pub rtti: bool,
    pub size: u64,
    pub bases: Vec<String>,
    pub derived: Vec<String>,
    pub vtables: Vec<u64>,
    pub methods: Vec<MemberRow>,
    pub ctors: Vec<MemberRow>,
    pub dtors: Vec<MemberRow>,
    pub ancestors: Vec<String>,
    pub tree: Option<TreeNode>,
    pub layout: Option<Vec<FieldRow>>,
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

fn member(v: &Value) -> Option<MemberRow> {
    Some(MemberRow {
        rva: jnum(&v["fn"])?,
        va: jnum(&v["va"]).unwrap_or(0),
        name: s(v, "name"),
        size: jnum(&v["size"]).unwrap_or(0),
        role: s(v, "role"),
        slot: v["slot"].as_i64().unwrap_or(-1) as i32,
        vtable: jnum(&v["vtable"]).unwrap_or(0),
        source: s(v, "source"),
        conf: s(v, "confidence"),
        user: v["user"].as_bool().unwrap_or(false),
        shadowed: v["shadowed"].as_bool().unwrap_or(false),
        mark: s(v, "override"),
        evidence: s(v, "evidence"),
    })
}

fn node(v: &Value) -> TreeNode {
    TreeNode { name: s(v, "name"), derived: v["derived"].as_array().map(|a| a.iter().map(node).collect()).unwrap_or_default() }
}

impl ClassDetail {
    pub fn parse(v: &Value) -> ClassDetail {
        let list = |k: &str| -> Vec<MemberRow> { v[k].as_array().map(|a| a.iter().filter_map(member).collect()).unwrap_or_default() };
        let strs = |k: &str| -> Vec<String> { v[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default() };
        ClassDetail {
            name: s(v, "name"),
            kind: s(v, "kind"),
            source: s(v, "source"),
            conf: s(v, "confidence"),
            user: v["user"].as_bool().unwrap_or(false),
            rtti: v["rtti"].as_bool().unwrap_or(false),
            size: jnum(&v["size"]).unwrap_or(0),
            bases: strs("bases"),
            derived: strs("derived"),
            vtables: v["vtables"].as_array().map(|a| a.iter().filter_map(|x| jnum(&x["rva"])).collect()).unwrap_or_default(),
            methods: list("methods"),
            ctors: list("ctors"),
            dtors: list("dtors"),
            ancestors: v["tree"]["ancestors"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
            tree: v.get("tree").filter(|t| t.get("root").is_some()).map(|t| node(&t["root"])),
            layout: v.get("layout").map(|l| {
                l["fields"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|f| FieldRow {
                                offset: jnum(&f["offset"]).unwrap_or(0),
                                size: jnum(&f["size"]).unwrap_or(0) as u32,
                                reads: jnum(&f["reads"]).unwrap_or(0) as u32,
                                writes: jnum(&f["writes"]).unwrap_or(0) as u32,
                                addr: jnum(&f["addr"]).unwrap_or(0) as u32,
                                accessors: f["accessors"].as_array().map(|x| x.iter().filter_map(|a| Some((jnum(&a["fn"])?, s(a, "kinds"), s(a, "class")))).collect()).unwrap_or_default(),
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            }),
        }
    }

    /// The constructor candidates, best first (real constructors before inlined sites).
    pub fn ctor_candidates(&self) -> Vec<&MemberRow> {
        let mut v: Vec<&MemberRow> = self.ctors.iter().filter(|m| !m.shadowed).collect();
        v.sort_by_key(|m| (!m.user, m.evidence.starts_with("inlined"), conf_rank(&m.conf) as i32 * -1, m.rva));
        v
    }

    pub fn dtor_candidates(&self) -> Vec<&MemberRow> {
        let mut v: Vec<&MemberRow> = self.dtors.iter().filter(|m| !m.shadowed).collect();
        v.sort_by_key(|m| (!m.user, (m.role != "dtor") as u8, conf_rank(&m.conf) as i32 * -1, m.rva));
        v
    }
}

pub fn conf_rank(c: &str) -> u8 {
    match c {
        "high" => 3,
        "med" => 2,
        "low" => 1,
        _ => 0,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum MethodSort {
    /// Virtual slots in slot order, then the rest by address (the default reading order).
    #[default]
    Slot,
    Address,
    Name,
    Role,
    Size,
    Source,
}

impl ClassDetail {
    pub fn visible_methods(&self, filter: &str, role: Option<&str>, sort: MethodSort, desc: bool) -> Vec<usize> {
        let f = filter.trim().to_lowercase();
        let mut v: Vec<usize> = (0..self.methods.len())
            .filter(|&i| {
                let m = &self.methods[i];
                (f.is_empty() || m.name.to_lowercase().contains(&f) || m.role.contains(&f) || format!("{:x}", m.va).contains(f.trim_start_matches("0x")))
                    && role.map(|r| m.role == r).unwrap_or(true)
            })
            .collect();
        let rank = |m: &MemberRow| match m.role.as_str() {
            "ctor" => 0,
            "dtor" => 1,
            "deleting-dtor" => 2,
            "virtual" => 3,
            "thunk" => 4,
            _ => 5,
        };
        v.sort_by(|&a, &b| {
            let (x, y) = (&self.methods[a], &self.methods[b]);
            match sort {
                MethodSort::Slot => (rank(x), if x.slot < 0 { i32::MAX } else { x.slot }, x.rva).cmp(&(rank(y), if y.slot < 0 { i32::MAX } else { y.slot }, y.rva)),
                MethodSort::Address => x.rva.cmp(&y.rva),
                MethodSort::Name => x.name.to_lowercase().cmp(&y.name.to_lowercase()),
                MethodSort::Role => (rank(x), x.rva).cmp(&(rank(y), y.rva)),
                MethodSort::Size => x.size.cmp(&y.size),
                MethodSort::Source => (x.user as u8, conf_rank(&x.conf), &x.source).cmp(&(y.user as u8, conf_rank(&y.conf), &y.source)),
            }
        });
        if desc {
            v.reverse();
        }
        v
    }
}
