//! Filtering and sorting of the function list (kept apart so it is unit-testable).
use super::funcs::{Chips, GroupRow, ModuleData, Sort, BIG_FUNCTION};
use std::collections::HashMap;

pub struct Query<'a> {
    pub text: &'a str,
    pub chips: &'a Chips,
    pub hide_library: bool,
    pub sort: Sort,
    pub descending: bool,
    /// Proposed names of unnamed library functions: the text filter finds them too.
    pub proposed: Option<&'a std::collections::HashMap<u64, super::libs::Proposal>>,
}

/// Indices into `md.funcs` that pass the filter, in display order.
pub fn apply(md: &ModuleData, q: &Query) -> Vec<u32> {
    let needle = q.text.trim().to_lowercase();
    let addr = crate::util::parse_num(&needle).filter(|_| needle.starts_with("0x") || needle.starts_with("sub_"));
    let mut out: Vec<u32> = Vec::with_capacity(md.funcs.len());
    for (i, f) in md.funcs.iter().enumerate() {
        if q.hide_library && f.is_lib() {
            continue;
        }
        let c = q.chips;
        if (c.named && !f.named) || (c.unnamed && f.named) || (c.library && !f.is_lib()) || (c.game && f.is_lib()) || (c.has_xrefs && f.fan_in == 0) || (c.big && f.size < BIG_FUNCTION) || (c.lib_only != 0 && f.lib != c.lib_only) {
            continue;
        }
        if !needle.is_empty() {
            let by_name = f.name.to_lowercase().contains(&needle) || (!f.named && q.proposed.and_then(|m| m.get(&f.rva)).map(|p| p.name.to_lowercase().contains(&needle)).unwrap_or(false));
            let ok = by_name || match addr {
                Some(a) => f.rva == a || f.rva + md.image_base == a || (a >= f.rva && a < f.rva + f.size as u64) || (a >= md.image_base && a - md.image_base >= f.rva && a - md.image_base < f.rva + f.size as u64),
                None => false,
            };
            if !ok {
                continue;
            }
        }
        out.push(i as u32);
    }
    match q.sort {
        Sort::Address => {}
        Sort::Size => out.sort_by_key(|&i| md.funcs[i as usize].size),
        Sort::FanIn => out.sort_by_key(|&i| md.funcs[i as usize].fan_in),
        Sort::Name => out.sort_by(|&a, &b| md.funcs[a as usize].name.to_lowercase().cmp(&md.funcs[b as usize].name.to_lowercase())),
        // The visual clustering is done by `group_by_library` / `group_by_namespace` over this same
        // order; address order within each section reads best and needs no extra sort here.
        Sort::Library | Sort::Namespace => {}
    }
    if q.descending {
        out.reverse();
    }
    out
}

/// Cluster an already-filtered `visible` list (indices into `md.funcs`) into the main function
/// list's "Group by library" sections: one header per library (game code first, then libraries
/// alphabetically by name), followed by its rows, in the order `visible` already has them.
/// A library whose id is in `collapsed` keeps its header but hides its rows.
/// The enclosing class / namespace of a demangled function name: everything before the LAST `::` that is
/// not inside a template `<...>` or a parameter `(...)`. `None` for a free function (no `::`, e.g. sub_X).
/// `BGameFile::reset` -> "BGameFile"; `BDynamicArray<X,4>::getSize` -> "BDynamicArray<X,4>";
/// `AK::Comm::Central::Init` -> "AK::Comm::Central".
pub fn class_of(name: &str) -> Option<&str> {
    let b = name.as_bytes();
    let (mut depth, mut last, mut i) = (0i32, None, 0usize);
    while i < b.len() {
        match b[i] {
            b'<' | b'(' | b'[' => depth += 1,
            b'>' | b')' | b']' => depth -= 1,
            b':' if depth <= 0 && i + 1 < b.len() && b[i + 1] == b':' => { last = Some(i); i += 1; }
            _ => {}
        }
        i += 1;
    }
    last.map(|p| &name[..p])
}

/// "Group by class / namespace": one collapsible section per enclosing class, sorted alphabetically, with
/// the free functions (no `::`) gathered last. Mirrors `group_by_library` but keyed by the class name.
pub fn group_by_namespace(md: &ModuleData, visible: &[u32], collapsed: &std::collections::HashSet<String>) -> Vec<GroupRow> {
    const FREE: &str = "(free functions)";
    let mut order: Vec<String> = Vec::new();
    let mut buckets: HashMap<String, Vec<u32>> = HashMap::new();
    for &ix in visible {
        let key = class_of(&md.funcs[ix as usize].name).unwrap_or(FREE).to_string();
        buckets.entry(key.clone()).or_insert_with(|| { order.push(key); Vec::new() }).push(ix);
    }
    order.sort_by_key(|k| (k == FREE, k.to_lowercase()));   // free functions last
    let mut out = Vec::with_capacity(visible.len() + order.len());
    for key in order {
        let rows = &buckets[&key];
        out.push(GroupRow::Header { lib: 0, name: key.clone(), count: rows.len() as u32 });
        if !collapsed.contains(&key) {
            out.extend(rows.iter().map(|&ix| GroupRow::Row(ix)));
        }
    }
    out
}

pub fn group_by_library(md: &ModuleData, visible: &[u32], collapsed: &std::collections::HashSet<u8>) -> Vec<GroupRow> {
    let mut order: Vec<u8> = Vec::new();
    let mut buckets: HashMap<u8, Vec<u32>> = HashMap::new();
    for &ix in visible {
        let lib = md.funcs[ix as usize].lib;
        buckets.entry(lib).or_insert_with(|| { order.push(lib); Vec::new() }).push(ix);
    }
    let lib_name = |lib: u8| -> String { if lib == 0 { "Program code".into() } else { md.libs.get(lib as usize - 1).cloned().unwrap_or_else(|| "library".into()) } };
    order.sort_by_key(|&lib| (lib != 0, lib_name(lib).to_lowercase()));
    let mut out = Vec::with_capacity(visible.len() + order.len());
    for lib in order {
        let rows = &buckets[&lib];
        out.push(GroupRow::Header { lib, name: lib_name(lib), count: rows.len() as u32 });
        if !collapsed.contains(&lib) {
            out.extend(rows.iter().map(|&ix| GroupRow::Row(ix)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Func;
    fn md() -> ModuleData {
        let f = |rva, size, name: &str, named, fan_in, lib| Func { rva, size, name: name.into(), named, fan_in, lib };
        ModuleData { image_base: 0x1000_0000, funcs: vec![f(0x10, 20, "alpha", true, 2, 0), f(0x40, 900, "sub_X", false, 0, 1), f(0x80, 50, "beta", true, 0, 0)], libs: vec!["crt".into()], ..Default::default() }
    }
    fn q<'a>(t: &'a str, c: &'a Chips, h: bool, s: Sort, d: bool) -> Query<'a> {
        Query { text: t, chips: c, hide_library: h, sort: s, descending: d, proposed: None }
    }
    #[test]
    fn class_of_handles_templates_and_namespaces() {
        assert_eq!(class_of("BGameFile::reset"), Some("BGameFile"));
        assert_eq!(class_of("AK::Comm::Central::Init"), Some("AK::Comm::Central"));
        assert_eq!(class_of("BDynamicArray<BGameFileManifest*,4>::getSize"), Some("BDynamicArray<BGameFileManifest*,4>"));
        assert_eq!(class_of("sub_8433F30C"), None);
        assert_eq!(class_of("memcpy"), None);
    }
    #[test]
    fn group_by_namespace_clusters_and_collapses() {
        let f = |rva, name: &str| Func { rva, size: 10, name: name.into(), named: true, fan_in: 0, lib: 0 };
        let m = ModuleData { image_base: 0x1000_0000, funcs: vec![f(0x10, "C::a"), f(0x20, "C::b"), f(0x30, "sub_30"), f(0x40, "D::x")], ..Default::default() };
        let vis = vec![0u32, 1, 2, 3];
        let none = std::collections::HashSet::new();
        let g = group_by_namespace(&m, &vis, &none);
        // headers C (2), D (1), then free functions (1); each followed by its rows
        let heads: Vec<(String, u32)> = g.iter().filter_map(|it| if let GroupRow::Header { name, count, .. } = it { Some((name.clone(), *count)) } else { None }).collect();
        assert_eq!(heads, vec![("C".into(), 2), ("D".into(), 1), ("(free functions)".into(), 1)]);
        assert_eq!(g.iter().filter(|it| matches!(it, GroupRow::Row(_))).count(), 4);
        let mut col = std::collections::HashSet::new();
        col.insert("C".to_string());
        let g2 = group_by_namespace(&m, &vis, &col);
        assert_eq!(g2.iter().filter(|it| matches!(it, GroupRow::Row(_))).count(), 2, "collapsing C hides only its 2 rows");
    }
    #[test]
    fn filters() {
        let m = md();
        let none = Chips::default();
        assert_eq!(apply(&m, &q("", &none, false, Sort::Address, false)).len(), 3);
        assert_eq!(apply(&m, &q("", &none, true, Sort::Address, false)), vec![0, 2]);
        assert_eq!(apply(&m, &q("ALP", &none, false, Sort::Address, false)), vec![0]);
        assert_eq!(apply(&m, &q("0x45", &none, false, Sort::Address, false)), vec![1]);
        assert_eq!(apply(&m, &q("", &none, false, Sort::Size, true)), vec![1, 2, 0]);
        let c = Chips { big: true, ..Default::default() };
        assert_eq!(apply(&m, &q("", &c, false, Sort::Address, false)), vec![1]);
        let c = Chips { lib_only: 2, ..Default::default() };
        assert!(apply(&m, &q("", &c, false, Sort::Address, false)).is_empty());
        let c = Chips { lib_only: 1, ..Default::default() };
        assert_eq!(apply(&m, &q("", &c, false, Sort::Address, false)), vec![1]);
        let mut pm = std::collections::HashMap::new();
        pm.insert(0x40u64, crate::model::libs::Proposal { rva: 0x40, name: "EVP_CipherInit_ex".into(), ..Default::default() });
        let mut qq = q("evp_cipher", &none, false, Sort::Address, false);
        assert!(apply(&m, &qq).is_empty());
        qq.proposed = Some(&pm);
        assert_eq!(apply(&m, &qq), vec![1], "the filter finds a function by its proposed name");
    }

    #[test]
    fn groups_game_code_first_then_libraries_alphabetically() {
        let f = |rva, lib| Func { rva, size: 8, name: format!("sub_{rva:x}"), named: false, fan_in: 0, lib };
        let m = ModuleData { image_base: 0, funcs: vec![f(0x10, 2), f(0x20, 0), f(0x30, 1), f(0x40, 2)], libs: vec!["zlib".into(), "OpenSSL".into()], ..Default::default() };
        let vis: Vec<u32> = (0..4).collect();
        let none = std::collections::HashSet::new();
        let g = group_by_library(&m, &vis, &none);
        assert_eq!(
            g,
            vec![
                GroupRow::Header { lib: 0, name: "Program code".into(), count: 1 },
                GroupRow::Row(1),
                GroupRow::Header { lib: 2, name: "OpenSSL".into(), count: 2 },
                GroupRow::Row(0),
                GroupRow::Row(3),
                GroupRow::Header { lib: 1, name: "zlib".into(), count: 1 },
                GroupRow::Row(2),
            ]
        );
        let collapsed: std::collections::HashSet<u8> = [2].into_iter().collect();
        let g2 = group_by_library(&m, &vis, &collapsed);
        assert_eq!(g2.len(), 5, "a collapsed library keeps its header but hides its rows");
    }
}
