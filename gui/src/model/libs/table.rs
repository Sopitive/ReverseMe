//! The member table of one library: rows, filter, sort, grouping (no drawing).
use super::hints::{group_of, source_hint};
use super::{Member, Proposal};
use crate::model::ModuleData;
use std::collections::HashMap;

/// What "Group by..." actually clusters a library's member table by, chosen once per library
/// from whatever data it has: real recovered classes (Havok and the like), else the source
/// object file each function's evidence names (most of OpenSSL, zlib, ...), else a plain
/// address-range bucketing - so every library gets SOME structure, never one flat table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKind {
    Class,
    SourceFile,
    Region,
}

impl GroupKind {
    /// The toolbar checkbox's own label, since "Group by class" would be misleading when there
    /// is no class data for this library.
    pub fn label(self) -> &'static str {
        match self {
            GroupKind::Class => "Group by class",
            GroupKind::SourceFile => "Group by object file",
            GroupKind::Region => "Group by region",
        }
    }
}

/// Whether `build`'s cascade already gives `rva` a useful group without falling back: a
/// recovered class, else the real name's prefix, else the proposed name's prefix.
fn has_name_group(md: &ModuleData, proposals: &HashMap<u64, Proposal>, class_of: &dyn Fn(u64) -> Option<String>, rva: u64) -> bool {
    if class_of(rva).is_some() {
        return true;
    }
    let Some(f) = md.find(rva) else { return false };
    group_of(&f.name).is_some() || proposals.get(&rva).map(|p| group_of(&p.name).is_some()).unwrap_or(false)
}

/// The toolbar checkbox's label for one library: `build` always groups every row somehow (its
/// cascade ends in `region_of`, which never fails), so this only names the DEEPEST tier that
/// tier actually had to reach for any of its members, since that's what the user is really
/// seeing grouped by. A class beats everything (Havok and the like); when none were recovered,
/// the name/proposed-name prefix already covers a library on its own (OpenSSL's EVP_/SSL_/...)
/// and that keeps the familiar "Group by class" wording (its tooltip already says "else the
/// name's prefix"); only the functions neither of those reaches (plain `sub_...`, no proposal -
/// most of OpenSSL/zlib/FMOD before names are proposed) decide between object file and region.
pub fn group_kind(members: &[Member], md: &ModuleData, proposals: &HashMap<u64, Proposal>, class_of: &dyn Fn(u64) -> Option<String>) -> GroupKind {
    if members.iter().any(|m| class_of(m.rva).is_some()) {
        return GroupKind::Class;
    }
    let leftover: Vec<&Member> = members.iter().filter(|m| !has_name_group(md, proposals, class_of, m.rva)).collect();
    if leftover.is_empty() {
        return GroupKind::Class;
    }
    if leftover.iter().any(|m| source_hint(m.evidence.iter().map(|s| s.as_str())).is_some()) {
        GroupKind::SourceFile
    } else {
        GroupKind::Region
    }
}

/// The address-range bucket `rva` falls into within `[lo, hi]`, split into roughly `buckets`
/// equal pieces of at least 0x1000 bytes (so a small library still gets a few buckets, not one).
pub fn region_of(rva: u64, lo: u64, hi: u64, buckets: u64) -> String {
    let span = (hi.saturating_sub(lo) + 1).max(1);
    let size = (span / buckets.max(1)).max(0x1000);
    let b0 = lo + (rva.saturating_sub(lo) / size) * size;
    format!("{b0:#06x}-{:#06x}", (b0 + size - 1).min(hi))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub enum Decision {
    #[default]
    Pending,
    Accepted,
    Rejected,
    /// Accepted under a name the user typed.
    Edited(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// A real name is in effect (yours, the exports, or an applied proposal).
    Named,
    /// No name yet, a proposal exists.
    Proposed,
    Unnamed,
    /// The proposal was rejected.
    Rejected,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Named => "named",
            Status::Proposed => "proposed",
            Status::Unnamed => "unnamed",
            Status::Rejected => "rejected",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Show {
    #[default]
    All,
    Unnamed,
    Proposed,
    Named,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Col {
    #[default]
    Address,
    Name,
    Proposed,
    Conf,
    Size,
    Status,
    /// How many places call this function (same metric as the main function list's "Callers" sort).
    FanIn,
}

#[derive(Clone, Debug, Default)]
pub struct TableQuery {
    pub text: String,
    pub show: Show,
    /// Hide rows whose proposal is weaker than this (0 = no limit; rows without a proposal are hidden when > 0).
    pub min_conf: f32,
    pub sort: Col,
    pub desc: bool,
    pub group: bool,
}

#[derive(Clone, Debug)]
pub struct Row {
    pub rva: u64,
    pub size: u32,
    pub current: String,
    pub named: bool,
    pub member_conf: f32,
    pub proposal: Option<Proposal>,
    pub decision: Decision,
    pub status: Status,
    /// A proposal exists but the function already has a real name: never overwritten.
    pub locked: bool,
    pub group: String,
    /// Places that call this function. The low-friction path to "who calls this" sorts and
    /// badges on this, same as the main function list's Callers sort.
    pub fan_in: u32,
}

impl Row {
    /// The name that would be written: the edited one, else the proposal's.
    pub fn new_name(&self) -> Option<String> {
        match &self.decision {
            Decision::Edited(n) => Some(n.clone()),
            Decision::Rejected => None,
            _ => self.proposal.as_ref().map(|p| p.name.clone()),
        }
    }
    pub fn conf(&self) -> f32 {
        self.proposal.as_ref().map(|p| p.conf).unwrap_or(0.0)
    }
}

pub struct Inputs<'a> {
    pub md: &'a ModuleData,
    pub members: &'a [Member],
    pub proposals: &'a HashMap<u64, Proposal>,
    pub decisions: &'a HashMap<u64, Decision>,
    pub class_of: &'a dyn Fn(u64) -> Option<String>,
}

pub fn build(i: &Inputs, q: &TableQuery) -> Vec<Row> {
    let needle = q.text.trim().to_lowercase();
    let mut rows: Vec<Row> = Vec::with_capacity(i.members.len());
    let (lo, hi) = i.members.iter().fold((u64::MAX, 0u64), |(lo, hi), m| (lo.min(m.rva), hi.max(m.rva)));
    for m in i.members {
        let Some(f) = i.md.find(m.rva) else { continue };
        let proposal = i.proposals.get(&m.rva).cloned();
        let decision = i.decisions.get(&m.rva).cloned().unwrap_or_default();
        let locked = f.named && proposal.is_some();
        let status = if f.named {
            Status::Named
        } else if decision == Decision::Rejected && proposal.is_some() {
            Status::Rejected
        } else if proposal.is_some() {
            Status::Proposed
        } else {
            Status::Unnamed
        };
        let shown_name = proposal.as_ref().map(|p| p.name.as_str()).unwrap_or("");
        // A class beats everything; then the real or proposed name's own prefix (EVP_...,
        // hkpWorld::...); only past that - nothing class- or name-shaped to go on - do we reach
        // for the evidence's source file, and past even that a plain address region, so every
        // row ends up in SOME group (never the old flat "(no class)" pile for most of a library).
        let group = (i.class_of)(m.rva)
            .or_else(|| group_of(&f.name))
            .or_else(|| group_of(shown_name))
            .or_else(|| source_hint(m.evidence.iter().map(|s| s.as_str())))
            .unwrap_or_else(|| region_of(m.rva, lo, hi, 20));
        let r = Row { rva: m.rva, size: if f.size > 0 { f.size } else { m.size }, current: f.name.clone(), named: f.named, member_conf: m.conf, proposal, decision, status, locked, group, fan_in: f.fan_in };
        let keep = match q.show {
            Show::All => true,
            Show::Unnamed => !r.named,
            Show::Proposed => r.proposal.is_some() && !r.named,
            Show::Named => r.named,
        };
        if !keep || (q.min_conf > 0.0 && (r.proposal.is_none() || r.conf() < q.min_conf)) {
            continue;
        }
        if !needle.is_empty() {
            let hay = format!("{} {} {:x} {:x} {}", r.current.to_lowercase(), r.proposal.as_ref().map(|p| p.name.to_lowercase()).unwrap_or_default(), r.rva, i.md.image_base + r.rva, r.group.to_lowercase());
            if !hay.contains(needle.trim_start_matches("0x")) && !hay.contains(&needle) {
                continue;
            }
        }
        rows.push(r);
    }
    sort(&mut rows, q);
    rows
}

pub fn sort(rows: &mut [Row], q: &TableQuery) {
    let key = |r: &Row| -> (String, i64) {
        match q.sort {
            Col::Address => (String::new(), r.rva as i64),
            Col::Name => (r.current.to_lowercase(), 0),
            Col::Proposed => (r.proposal.as_ref().map(|p| p.name.to_lowercase()).unwrap_or_else(|| "\u{10ffff}".into()), 0),
            Col::Conf => (String::new(), (r.conf() * 10000.0) as i64),
            Col::Size => (String::new(), r.size as i64),
            Col::Status => (r.status.label().to_string(), 0),
            Col::FanIn => (String::new(), r.fan_in as i64),
        }
    };
    rows.sort_by(|a, b| {
        let mut o = key(a).cmp(&key(b)).then(a.rva.cmp(&b.rva));
        if q.desc {
            o = o.reverse();
        }
        if q.group {
            // ungrouped last, groups alphabetical, then the chosen order inside a group
            return (a.group.is_empty(), a.group.to_lowercase()).cmp(&(b.group.is_empty(), b.group.to_lowercase())).then(o);
        }
        o
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Func;

    fn md() -> ModuleData {
        let f = |rva, name: &str, named| Func { rva, size: 10 + rva as u32 % 7, name: name.into(), named, fan_in: 0, lib: 1 };
        ModuleData { image_base: 0x1000_0000, funcs: vec![f(0x10, "sub_A", false), f(0x20, "hkpWorld::step", true), f(0x30, "sub_C", false), f(0x40, "sub_D", false)], libs: vec!["havok".into()], ..Default::default() }
    }
    fn prop(rva: u64, name: &str, conf: f32) -> Proposal {
        Proposal { rva, name: name.into(), conf, tier: "T1".into(), ..Default::default() }
    }
    fn members() -> Vec<Member> {
        [0x10, 0x20, 0x30, 0x40].iter().map(|&rva| Member { rva, size: 8, conf: 0.8, evidence: vec![] }).collect()
    }

    #[test]
    fn filter_sort_group() {
        let (md, ms) = (md(), members());
        let props: HashMap<u64, Proposal> = [(0x10, prop(0x10, "hkpWorld_a", 0.9)), (0x20, prop(0x20, "other", 0.9)), (0x30, prop(0x30, "EVP_x", 0.4))].into_iter().collect();
        let mut dec = HashMap::new();
        dec.insert(0x30u64, Decision::Rejected);
        let none = |_: u64| None;
        let i = Inputs { md: &md, members: &ms, proposals: &props, decisions: &dec, class_of: &none };
        let mut q = TableQuery::default();
        assert_eq!(build(&i, &q).len(), 4);
        let r = build(&i, &q);
        assert_eq!(r[1].status, Status::Named);
        assert!(r[1].locked, "a named function with a proposal is locked");
        assert_eq!(r[2].status, Status::Rejected);
        assert_eq!(r[3].status, Status::Unnamed);
        q.show = Show::Proposed;
        assert_eq!(build(&i, &q).iter().map(|r| r.rva).collect::<Vec<_>>(), vec![0x10, 0x30]);
        q.show = Show::Unnamed;
        assert_eq!(build(&i, &q).len(), 3);
        q.min_conf = 0.5;
        assert_eq!(build(&i, &q).iter().map(|r| r.rva).collect::<Vec<_>>(), vec![0x10]);
        q = TableQuery { text: "evp".into(), ..Default::default() };
        assert_eq!(build(&i, &q).iter().map(|r| r.rva).collect::<Vec<_>>(), vec![0x30]);
        q = TableQuery { sort: Col::Conf, desc: true, ..Default::default() };
        assert_eq!(build(&i, &q)[3].rva, 0x40);
        q = TableQuery { group: true, ..Default::default() };
        let g: Vec<String> = build(&i, &q).iter().map(|r| r.group.clone()).collect();
        // 0x40 has no class, name or proposal to go on, so it now falls all the way to an
        // address region instead of the old empty "" group (which always sorted last); sorted
        // alphabetically among real groups, that bucket's "0x..." label sorts first.
        assert_eq!(g, vec!["0x0010-0x0040", "EVP", "hkpWorld", "hkpWorld"]);
    }

    #[test]
    fn edited_and_rejected_names() {
        let mut r = Row { rva: 1, size: 1, current: "sub_1".into(), named: false, member_conf: 0.5, proposal: Some(prop(1, "A", 0.9)), decision: Decision::Pending, status: Status::Proposed, locked: false, group: String::new(), fan_in: 0 };
        assert_eq!(r.new_name().as_deref(), Some("A"));
        r.decision = Decision::Edited("B".into());
        assert_eq!(r.new_name().as_deref(), Some("B"));
        r.decision = Decision::Rejected;
        assert_eq!(r.new_name(), None);
    }

    /// `fan_in` (callers) comes from the module's `Func`, and sorts like the other numeric columns:
    /// the low-friction "who calls this" path (table.rs row badge / context menu) depends on it.
    #[test]
    fn fan_in_sorts_like_the_function_list() {
        let f = |rva, fan_in| Func { rva, size: 8, name: format!("sub_{rva:x}"), named: false, fan_in, lib: 1 };
        let md = ModuleData { image_base: 0x1000_0000, funcs: vec![f(0x10, 0), f(0x20, 5), f(0x30, 2)], libs: vec!["havok".into()], ..Default::default() };
        let ms: Vec<Member> = [0x10, 0x20, 0x30].iter().map(|&rva| Member { rva, size: 8, conf: 0.8, evidence: vec![] }).collect();
        let (props, dec, none) = (HashMap::new(), HashMap::new(), |_: u64| None);
        let i = Inputs { md: &md, members: &ms, proposals: &props, decisions: &dec, class_of: &none };
        let rows = build(&i, &TableQuery::default());
        assert_eq!(rows.iter().map(|r| r.fan_in).collect::<Vec<_>>(), vec![0, 5, 2]);
        let desc = build(&i, &TableQuery { sort: Col::FanIn, desc: true, ..Default::default() });
        assert_eq!(desc.iter().map(|r| r.rva).collect::<Vec<_>>(), vec![0x20, 0x30, 0x10]);
    }

    /// A library with zero recovered classes AND nothing name-shaped (plain `sub_...`, no
    /// proposal) must not fall back to one giant flat "(no class)" table: `group_kind` (the
    /// checkbox's label) says object file when evidence names one, else region; and a library
    /// whose name/proposed-name prefix already covers it (OpenSSL's EVP_, once proposed) keeps
    /// the familiar "Group by class" label, since that tier's tooltip already covers it.
    #[test]
    fn group_kind_falls_back_when_there_is_no_class_data() {
        let f = |rva| Func { rva, size: 8, name: format!("sub_{rva:x}"), named: false, fan_in: 0, lib: 1 };
        let md = ModuleData { image_base: 0, funcs: vec![f(0x10)], libs: vec!["openssl".into()], ..Default::default() };
        let (none, no_props) = (|_: u64| None, HashMap::new());
        let with_file = [Member { rva: 0x10, size: 8, conf: 0.8, evidence: vec!["source: crypto/evp/evp_enc.c line 40".into()] }];
        assert_eq!(group_kind(&with_file, &md, &no_props, &none), GroupKind::SourceFile);
        assert_eq!(GroupKind::SourceFile.label(), "Group by object file");
        let no_evidence = [Member { rva: 0x10, size: 8, conf: 0.8, evidence: vec![] }];
        assert_eq!(group_kind(&no_evidence, &md, &no_props, &none), GroupKind::Region);
        assert_eq!(GroupKind::Region.label(), "Group by region");
        let has_class = |rva: u64| (rva == 0x10).then(|| "hkpWorld".to_string());
        assert_eq!(group_kind(&no_evidence, &md, &no_props, &has_class), GroupKind::Class);
        let named_props: HashMap<u64, Proposal> = [(0x10, Proposal { rva: 0x10, name: "EVP_Func".into(), ..Default::default() })].into_iter().collect();
        assert_eq!(group_kind(&no_evidence, &md, &named_props, &none), GroupKind::Class, "a proposed name's own prefix is enough, no need to fall back further");
    }

    #[test]
    fn region_of_buckets_a_library_without_any_other_grouping_data() {
        assert_eq!(region_of(0x10, 0, 0xFFFF, 16), "0x0000-0x0fff");
        assert_eq!(region_of(0x2000, 0, 0xFFFF, 16), "0x2000-0x2fff");
        assert_eq!(region_of(0x10, 0, 0x2FF, 16), "0x0000-0x02ff", "a tiny library's one bucket is clamped to its own end, not padded past it");
    }

    #[test]
    fn builds_rows_grouped_by_object_file_then_region_when_no_class_or_name_data_exists() {
        let f = |rva| Func { rva, size: 8, name: format!("sub_{rva:x}"), named: false, fan_in: 0, lib: 1 };
        let md = ModuleData { image_base: 0, funcs: vec![f(0x10), f(0x20)], libs: vec!["openssl".into()], ..Default::default() };
        let ms = vec![
            Member { rva: 0x10, size: 8, conf: 0.8, evidence: vec!["source: crypto/evp/evp_enc.c".into()] },
            Member { rva: 0x20, size: 8, conf: 0.8, evidence: vec![] },
        ];
        let (props, dec, none) = (HashMap::new(), HashMap::new(), |_: u64| None);
        let i = Inputs { md: &md, members: &ms, proposals: &props, decisions: &dec, class_of: &none };
        let g: Vec<String> = build(&i, &TableQuery::default()).iter().map(|r| r.group.clone()).collect();
        assert_eq!(g, vec!["crypto/evp/evp_enc.c".to_string(), "0x0010-0x0020".to_string()], "the one with no class, name or evidence at all still lands in an address region, not a flat pile");
    }
}
