//! Version differences between two builds: which function corresponds to which (`builddiff --json`,
//! the cross-architecture `xmatch` JSONL), the changed-functions list and its filters, an aligned line
//! diff of two decompiles, callee/caller matching through the correspondence, and the rebuild
//! equivalence tester's rows (`equiv.py` JSONL). Plain data, no drawing, no backend.
use crate::util::jnum;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Where a correspondence came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CorrKind {
    /// `reverseme builddiff --json` (x64 to x64): tiers N S H P C T, CHANGED / SUSPECT flags, instruction counts.
    BuildDiff,
    /// `tools/xmatch` JSONL (PowerPC xex to x64, architecture-neutral evidence): tiers S P K with a score.
    XMatch,
    /// `reverseme xdiff --json` (any architecture: IR fingerprints, src/XMatch.h): tiers A (anchors) and P (aligned).
    XDiff,
}

#[derive(Clone, Debug, Default)]
pub struct Pair {
    pub a: u64,
    pub b: u64,
    pub tier: u8,
    pub score: f32,
    pub changed: bool,
    pub suspect: bool,
    /// Instruction counts (builddiff only; 0 = unknown).
    pub insns_a: u32,
    pub insns_b: u32,
}

#[derive(Clone, Debug)]
pub struct Corr {
    pub kind: CorrKind,
    /// What produced it, for the header ("builddiff", "xmatch file xm.jsonl").
    pub label: String,
    pub pairs: Vec<Pair>,
    pub by_a: HashMap<u64, u32>,
    pub by_b: HashMap<u64, u32>,
    /// (tier letter, count) in display order.
    pub tiers: Vec<(u8, usize)>,
    pub changed: usize,
    pub suspect: usize,
    /// Function counts the producer saw (0 = not reported).
    pub fn_a: usize,
    pub fn_b: usize,
}

impl Corr {
    fn build(kind: CorrKind, label: String, mut pairs: Vec<Pair>, fn_a: usize, fn_b: usize) -> Corr {
        pairs.sort_by_key(|p| p.a);
        pairs.dedup_by_key(|p| (p.a, p.b));
        let mut by_a = HashMap::with_capacity(pairs.len());
        let mut by_b = HashMap::with_capacity(pairs.len());
        let mut tc: HashMap<u8, usize> = HashMap::new();
        for (i, p) in pairs.iter().enumerate() {
            by_a.entry(p.a).or_insert(i as u32);
            by_b.entry(p.b).or_insert(i as u32);
            *tc.entry(p.tier).or_default() += 1;
        }
        let order = b"NSHPCTK";
        let mut tiers: Vec<(u8, usize)> = tc.into_iter().collect();
        tiers.sort_by_key(|(t, _)| order.iter().position(|o| o == t).unwrap_or(99));
        let changed = pairs.iter().filter(|p| p.changed).count();
        let suspect = pairs.iter().filter(|p| p.suspect).count();
        Corr { kind, label, pairs, by_a, by_b, tiers, changed, suspect, fn_a, fn_b }
    }

    pub fn of_a(&self, a: u64) -> Option<&Pair> {
        self.by_a.get(&a).map(|&i| &self.pairs[i as usize])
    }
    pub fn of_b(&self, b: u64) -> Option<&Pair> {
        self.by_b.get(&b).map(|&i| &self.pairs[i as usize])
    }

    /// The same correspondence seen from the other side (B becomes A).
    pub fn swapped(&self) -> Corr {
        let pairs = self.pairs.iter().map(|p| Pair { a: p.b, b: p.a, insns_a: p.insns_b, insns_b: p.insns_a, ..p.clone() }).collect();
        Corr::build(self.kind, self.label.clone(), pairs, self.fn_b, self.fn_a)
    }

    /// One line for the header: "970 matched: S 571, H 342, ... ; 455 changed, 54 suspect".
    pub fn summary(&self) -> String {
        let t: Vec<String> = self.tiers.iter().map(|(t, n)| format!("{} {}", *t as char, n)).collect();
        let mut s = format!("{} matched ({})", self.pairs.len(), t.join(", "));
        if self.kind == CorrKind::BuildDiff {
            s.push_str(&format!("; {} changed, {} suspect", self.changed, self.suspect));
        }
        s
    }
}

/// What a tier letter means, for tooltips and the legend.
pub fn tier_label(kind: CorrKind, t: u8) -> &'static str {
    match (kind, t) {
        (_, b'N') => "names: both builds carry the same name",
        (CorrKind::XMatch, b'S') => "strings: shares string literals no other function uses (score = their weight)",
        (_, b'S') => "strings: references a string no other function uses",
        (_, b'H') => "structure: same instruction-structure hash",
        (CorrKind::XMatch, b'P') => "propagated: the mutual best candidate among a matched pair's callers / callees",
        (CorrKind::XDiff, b'P') => "aligned: in step in a matched pair's call sequence, sharing at least one feature (measured ~89% right)",
        (_, b'P') => "propagated along the call graph from matched neighbours",
        (_, b'C') => "callee tuple: calls the same matched functions",
        (_, b'T') => "thunk: a jump stub to a matched function",
        (_, b'K') => "constants: shares rare immediate constants",
        (CorrKind::XDiff, b'A') => "anchor: shares rare features -- strings, folded constants, switch case values, vtable slots (measured 96% right)",
        _ => "matched",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum Conf {
    Low,
    Med,
    High,
}

impl Conf {
    pub fn as_str(self) -> &'static str {
        match self {
            Conf::High => "high",
            Conf::Med => "med",
            Conf::Low => "low",
        }
    }
}

/// How sure a match is, from its tier and flags. Used for the badge and the confidence a ported name
/// is written with (the store and every verb show a `low` name as a guess).
pub fn confidence(kind: CorrKind, p: &Pair) -> Conf {
    let c = match (kind, p.tier) {
        (_, b'N') | (_, b'T') => Conf::High,
        (CorrKind::BuildDiff, b'S') | (CorrKind::BuildDiff, b'H') => Conf::High,
        (CorrKind::BuildDiff, _) => Conf::Med,
        (CorrKind::XMatch, b'S') if p.score >= 5.0 => Conf::High,
        (CorrKind::XMatch, b'S') | (CorrKind::XMatch, b'K') => Conf::Med,
        (CorrKind::XMatch, _) if p.score >= 3.0 => Conf::Med,
        (CorrKind::XMatch, _) => Conf::Low,
        (CorrKind::XDiff, b'A') => Conf::Med,
        (CorrKind::XDiff, _) => Conf::Low,   // a ported aligned name shows as a guess
    };
    if p.suspect {
        Conf::Low
    } else if p.changed && c == Conf::High {
        Conf::Med
    } else {
        c
    }
}

/// `builddiff --json`: {module, a, b, fnA, fnB, matched, tierN..tierC, changed, suspect, onlyA, onlyB,
/// matches:[{a,b,tier,changed,suspect,insnsA,insnsB}]}.
pub fn parse_builddiff(v: &Value, label: &str) -> Result<Corr, String> {
    let m = v["matches"].as_array().ok_or("no \"matches\" array (not builddiff --json output)")?;
    let mut pairs = Vec::with_capacity(m.len());
    for r in m {
        let (Some(a), Some(b)) = (jnum(&r["a"]), jnum(&r["b"])) else { continue };
        pairs.push(Pair {
            a,
            b,
            tier: r["tier"].as_str().and_then(|s| s.bytes().next()).unwrap_or(b'?'),
            score: 0.0,
            changed: r["changed"].as_bool().unwrap_or(false),
            suspect: r["suspect"].as_bool().unwrap_or(false),
            insns_a: jnum(&r["insnsA"]).unwrap_or(0) as u32,
            insns_b: jnum(&r["insnsB"]).unwrap_or(0) as u32,
        });
    }
    let n = |k: &str| jnum(&v[k]).unwrap_or(0) as usize;
    // xdiff writes builddiff's shape, with its own tiers (tierA / tierP)
    let kind = if v.get("tierA").is_some() { CorrKind::XDiff } else { CorrKind::BuildDiff };
    Ok(Corr::build(kind, label.to_string(), pairs, n("fnA"), n("fnB")))
}

/// `xmatch.py` JSONL: one `{a, b, a_name, b_name, tier, score}` per line. A builddiff JSON document
/// saved to a file is accepted too (it starts with `{"module"` and has `matches`).
pub fn parse_match_file(text: &str, label: &str) -> Result<Corr, String> {
    let t = text.trim_start();
    if t.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(t) {
            if v.get("matches").is_some() {
                return parse_builddiff(&v, label);
            }
        }
    }
    let mut pairs = vec![];
    let mut bad = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let Ok(r) = serde_json::from_str::<Value>(line) else { bad += 1; continue };
        let (Some(a), Some(b)) = (jnum(&r["a"]), jnum(&r["b"])) else { bad += 1; continue };
        pairs.push(Pair {
            a,
            b,
            tier: r["tier"].as_str().and_then(|s| s.bytes().next()).unwrap_or(b'?'),
            score: r["score"].as_f64().unwrap_or(0.0) as f32,
            changed: r["changed"].as_bool().unwrap_or(false),
            suspect: r["suspect"].as_bool().unwrap_or(false),
            insns_a: 0,
            insns_b: 0,
        });
    }
    if pairs.is_empty() {
        return Err(format!("no match rows found ({} line(s) were not {{a, b, tier, score}} JSON)", bad));
    }
    Ok(Corr::build(CorrKind::XMatch, label.to_string(), pairs, 0, 0))
}

/// How well a correspondence's sides land on two function tables: (share of `a` that start a function
/// in A, share of `b` that start one in B). A swapped file shows up as low numbers that become high
/// when the sides are exchanged.
pub fn fit(c: &Corr, a_starts: &dyn Fn(u64) -> bool, b_starts: &dyn Fn(u64) -> bool) -> (f32, f32) {
    let n = c.pairs.len().max(1) as f32;
    let fa = c.pairs.iter().filter(|p| a_starts(p.a)).count() as f32 / n;
    let fb = c.pairs.iter().filter(|p| b_starts(p.b)).count() as f32 / n;
    (fa, fb)
}

// ---------------------------------------------------------------------------------------------
// the changed-functions list

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Row {
    Pair(u32),
    /// Only in A: removed in B, or not matched.
    OnlyA(u64),
    /// Only in B: added in B, or not matched.
    OnlyB(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Show {
    All,
    #[default]
    Changed,
    Matched,
    Suspect,
    OnlyA,
    OnlyB,
    /// Pairs whose behavioural evidence says they differ (equivalence rows / a symeq verdict).
    Divergent,
}

impl Show {
    pub const ALL: [Show; 7] = [Show::Changed, Show::Matched, Show::Suspect, Show::Divergent, Show::OnlyB, Show::OnlyA, Show::All];
    pub fn label(self) -> &'static str {
        match self {
            Show::All => "Everything",
            Show::Changed => "Changed",
            Show::Matched => "All matched",
            Show::Suspect => "Suspect",
            Show::OnlyA => "Only in A (removed)",
            Show::OnlyB => "Only in B (added)",
            Show::Divergent => "Behaviour differs",
        }
    }
    pub fn help(self) -> &'static str {
        match self {
            Show::All => "Every matched pair (most changed first), then everything only in B, then everything only in A",
            Show::Changed => "Matched pairs whose body changed, most changed first (SUSPECT matches have their own filter)",
            Show::Matched => "Every matched pair, most changed first",
            Show::Suspect => "Matches whose body size differs more than 2x: check before trusting them",
            Show::OnlyA => "Functions of A with no counterpart in B: removed, inlined, or simply not matched",
            Show::OnlyB => "Functions of B with no counterpart in A: added, or not matched",
            Show::Divergent => "Pairs with behavioural evidence (equivalence test or symeq) that they behave differently",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Filter {
    pub text: String,
    pub show: Show,
    /// Only this tier (letter), None = any.
    pub tier: Option<u8>,
    /// Only functions that carry a real name on the A side.
    pub named_a: bool,
}

/// How much a matched pair changed, 0 (identical shape) upward. Instruction counts when the producer
/// gave them, else the function sizes; CHANGED and SUSPECT add on top so they sort first.
pub fn change_score(p: &Pair, size_a: u32, size_b: u32) -> f32 {
    let (x, y) = if p.insns_a > 0 || p.insns_b > 0 { (p.insns_a as f32, p.insns_b as f32) } else { (size_a as f32, size_b as f32) };
    // a side whose size is unknown (0: e.g. an image without unwind data) says nothing about change
    let rel = if x == 0.0 || y == 0.0 { 0.0 } else { (x - y).abs() / x.max(y) };
    rel + if p.changed { 0.5 } else { 0.0 } + if p.suspect { 1.0 } else { 0.0 }
}

pub struct ListCtx<'a> {
    pub corr: &'a Corr,
    pub a_funcs: &'a [crate::model::Func],
    pub b_funcs: &'a [crate::model::Func],
    /// Behaviour differs for this pair (equivalence rows / symeq), when known.
    pub divergent: &'a dyn Fn(&Pair) -> bool,
}

fn func_of(fs: &[crate::model::Func], rva: u64) -> Option<&crate::model::Func> {
    fs.binary_search_by_key(&rva, |f| f.rva).ok().map(|i| &fs[i])
}

/// The rows of the changed-functions list for a filter, in display order.
pub fn build_rows(cx: &ListCtx, f: &Filter) -> Vec<Row> {
    let needle = f.text.trim().to_lowercase();
    let addr = crate::util::parse_num(&needle);
    let name_a = |r: u64| func_of(cx.a_funcs, r);
    let name_b = |r: u64| func_of(cx.b_funcs, r);
    let text_ok = |a: Option<u64>, b: Option<u64>| -> bool {
        if needle.is_empty() {
            return true;
        }
        if let Some(x) = addr {
            if a == Some(x) || b == Some(x) {
                return true;
            }
        }
        a.and_then(name_a).is_some_and(|fa| fa.name.to_lowercase().contains(&needle)) || b.and_then(name_b).is_some_and(|fb| fb.name.to_lowercase().contains(&needle))
    };
    let named_ok = |a: Option<u64>| !f.named_a || a.and_then(name_a).is_some_and(|x| x.named);
    let mut out = vec![];
    let want_pairs = matches!(f.show, Show::All | Show::Changed | Show::Matched | Show::Suspect | Show::Divergent);
    if want_pairs {
        let mut v: Vec<(f32, u32)> = vec![];
        for (i, p) in cx.corr.pairs.iter().enumerate() {
            if f.tier.is_some_and(|t| t != p.tier) {
                continue;
            }
            let sa = name_a(p.a).map(|x| x.size).unwrap_or(0);
            let sb = name_b(p.b).map(|x| x.size).unwrap_or(0);
            let sc = change_score(p, sa, sb);
            let keep = match f.show {
                // no instruction counts and a size missing on a side: nothing to judge change by, keep the pair
                Show::Changed => (p.changed || sc > 0.0 || (p.insns_a == 0 && p.insns_b == 0 && (sa == 0 || sb == 0))) && !p.suspect,
                Show::Suspect => p.suspect,
                Show::Divergent => (cx.divergent)(p),
                _ => true,
            };
            if keep && named_ok(Some(p.a)) && text_ok(Some(p.a), Some(p.b)) {
                v.push((sc, i as u32));
            }
        }
        v.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap_or(std::cmp::Ordering::Equal).then(x.1.cmp(&y.1)));
        out.extend(v.into_iter().map(|(_, i)| Row::Pair(i)));
    }
    if f.tier.is_none() && matches!(f.show, Show::All | Show::OnlyB) && !f.named_a {
        let mut v: Vec<&crate::model::Func> = cx.b_funcs.iter().filter(|x| !cx.corr.by_b.contains_key(&x.rva) && text_ok(None, Some(x.rva))).collect();
        v.sort_by(|x, y| y.size.cmp(&x.size).then(x.rva.cmp(&y.rva)));
        out.extend(v.into_iter().map(|x| Row::OnlyB(x.rva)));
    }
    if f.tier.is_none() && matches!(f.show, Show::All | Show::OnlyA) {
        let mut v: Vec<&crate::model::Func> = cx.a_funcs.iter().filter(|x| !cx.corr.by_a.contains_key(&x.rva) && named_ok(Some(x.rva)) && text_ok(Some(x.rva), None)).collect();
        v.sort_by(|x, y| y.size.cmp(&x.size).then(x.rva.cmp(&y.rva)));
        out.extend(v.into_iter().map(|x| Row::OnlyA(x.rva)));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// callee / caller lists through the correspondence

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CallMark {
    /// The counterpart is in the other side's list too.
    Matched(u64),
    /// The function has a counterpart, but the other side does not call it / is not called by it:
    /// on the A list that is a call REMOVED in B, on the B list a call ADDED in B.
    Moved(u64),
    /// No counterpart known (unmatched function).
    Unmatched,
}

/// Mark each entry of A's list and B's list: present on both sides, only on this side, or unmatched.
pub fn mark_calls(list_a: &[u64], list_b: &[u64], c: &Corr) -> (Vec<CallMark>, Vec<CallMark>) {
    let sa: HashSet<u64> = list_a.iter().copied().collect();
    let sb: HashSet<u64> = list_b.iter().copied().collect();
    let ma = list_a.iter().map(|x| match c.of_a(*x) {
        Some(p) if sb.contains(&p.b) => CallMark::Matched(p.b),
        Some(p) => CallMark::Moved(p.b),
        None => CallMark::Unmatched,
    }).collect();
    let mb = list_b.iter().map(|y| match c.of_b(*y) {
        Some(p) if sa.contains(&p.a) => CallMark::Matched(p.a),
        Some(p) => CallMark::Moved(p.a),
        None => CallMark::Unmatched,
    }).collect();
    (ma, mb)
}

// ---------------------------------------------------------------------------------------------
// aligned line diff

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Same,
    /// Only on the A side (removed in B).
    Del,
    /// Only on the B side (added in B).
    Add,
    /// A line replaced by a different one (a Del + Add pair shown side by side).
    Change,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DRow {
    pub a: Option<u32>,
    pub b: Option<u32>,
    pub op: Op,
}

#[derive(Clone, Debug, Default)]
pub struct DiffStats {
    pub same: usize,
    pub changed: usize,
    pub added: usize,
    pub removed: usize,
}

pub fn stats(rows: &[DRow]) -> DiffStats {
    let mut s = DiffStats::default();
    for r in rows {
        match r.op {
            Op::Same => s.same += 1,
            Op::Change => s.changed += 1,
            Op::Add => s.added += 1,
            Op::Del => s.removed += 1,
        }
    }
    s
}

/// Index of the first row of each change block (a run of non-Same rows), for next / previous change.
pub fn change_starts(rows: &[DRow]) -> Vec<usize> {
    let mut v = vec![];
    for (i, r) in rows.iter().enumerate() {
        if r.op != Op::Same && (i == 0 || rows[i - 1].op == Op::Same) {
            v.push(i);
        }
    }
    v
}

/// Diff two line sequences already normalised for comparison (`ka`, `kb`): the longest common
/// subsequence on exact lines, then each run of removed + added lines is paired up as Change rows so
/// the two sides stay aligned. Big inputs are split at lines unique to both sides (patience anchors)
/// so the quadratic part only runs on the gaps.
pub fn line_diff(ka: &[String], kb: &[String]) -> Vec<DRow> {
    let mut raw: Vec<(Option<u32>, Option<u32>)> = vec![];
    diff_range(ka, kb, 0, ka.len(), 0, kb.len(), &mut raw, 0);
    // pair up runs: ...Del Del Add Add... -> Change Change
    let mut out = vec![];
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            (Some(a), Some(b)) => {
                out.push(DRow { a: Some(a), b: Some(b), op: Op::Same });
                i += 1;
            }
            _ => {
                let mut dels = vec![];
                let mut adds = vec![];
                while i < raw.len() && !(raw[i].0.is_some() && raw[i].1.is_some()) {
                    if let Some(a) = raw[i].0 { dels.push(a); }
                    if let Some(b) = raw[i].1 { adds.push(b); }
                    i += 1;
                }
                let n = dels.len().max(adds.len());
                for k in 0..n {
                    let (a, b) = (dels.get(k).copied(), adds.get(k).copied());
                    let op = match (a, b) { (Some(_), Some(_)) => Op::Change, (Some(_), None) => Op::Del, _ => Op::Add };
                    out.push(DRow { a, b, op });
                }
            }
        }
    }
    out
}

const DP_CELLS: usize = 3_000_000;

fn diff_range(ka: &[String], kb: &[String], mut a0: usize, mut a1: usize, mut b0: usize, mut b1: usize, out: &mut Vec<(Option<u32>, Option<u32>)>, depth: u32) {
    // common prefix
    while a0 < a1 && b0 < b1 && ka[a0] == kb[b0] {
        out.push((Some(a0 as u32), Some(b0 as u32)));
        a0 += 1;
        b0 += 1;
    }
    let mut tail = vec![];
    while a1 > a0 && b1 > b0 && ka[a1 - 1] == kb[b1 - 1] {
        a1 -= 1;
        b1 -= 1;
        tail.push((Some(a1 as u32), Some(b1 as u32)));
    }
    let (n, m) = (a1 - a0, b1 - b0);
    if n == 0 || m == 0 {
        for i in a0..a1 { out.push((Some(i as u32), None)); }
        for j in b0..b1 { out.push((None, Some(j as u32))); }
    } else if (n + 1) * (m + 1) <= DP_CELLS {
        lcs_dp(ka, kb, a0, a1, b0, b1, out);
    } else if let Some(anchors) = (depth < 8).then(|| patience_anchors(ka, kb, a0, a1, b0, b1)).filter(|v| !v.is_empty()) {
        let (mut pa, mut pb) = (a0, b0);
        for (x, y) in anchors {
            diff_range(ka, kb, pa, x, pb, y, out, depth + 1);
            out.push((Some(x as u32), Some(y as u32)));
            pa = x + 1;
            pb = y + 1;
        }
        diff_range(ka, kb, pa, a1, pb, b1, out, depth + 1);
    } else {
        // nothing to anchor on and too big to align exactly: one changed block
        for i in a0..a1 { out.push((Some(i as u32), None)); }
        for j in b0..b1 { out.push((None, Some(j as u32))); }
    }
    out.extend(tail.into_iter().rev());
}

fn lcs_dp(ka: &[String], kb: &[String], a0: usize, a1: usize, b0: usize, b1: usize, out: &mut Vec<(Option<u32>, Option<u32>)>) {
    let (n, m) = (a1 - a0, b1 - b0);
    let w = m + 1;
    // suffix LCS lengths: t[i][j] = LCS(a[i..], b[j..])
    let mut t = vec![0u32; (n + 1) * w];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[i * w + j] = if ka[a0 + i] == kb[b0 + j] { t[(i + 1) * w + j + 1] + 1 } else { t[(i + 1) * w + j].max(t[i * w + j + 1]) };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if ka[a0 + i] == kb[b0 + j] {
            out.push((Some((a0 + i) as u32), Some((b0 + j) as u32)));
            i += 1;
            j += 1;
        } else if t[(i + 1) * w + j] >= t[i * w + j + 1] {
            out.push((Some((a0 + i) as u32), None));
            i += 1;
        } else {
            out.push((None, Some((b0 + j) as u32)));
            j += 1;
        }
    }
    while i < n { out.push((Some((a0 + i) as u32), None)); i += 1; }
    while j < m { out.push((None, Some((b0 + j) as u32))); j += 1; }
}

/// Lines that occur exactly once on each side, kept in an order both sides agree on (longest increasing run).
fn patience_anchors(ka: &[String], kb: &[String], a0: usize, a1: usize, b0: usize, b1: usize) -> Vec<(usize, usize)> {
    let mut ca: HashMap<&str, (u32, usize)> = HashMap::new();
    for i in a0..a1 {
        let e = ca.entry(ka[i].as_str()).or_insert((0, i));
        e.0 += 1;
    }
    let mut cb: HashMap<&str, (u32, usize)> = HashMap::new();
    for j in b0..b1 {
        let e = cb.entry(kb[j].as_str()).or_insert((0, j));
        e.0 += 1;
    }
    let mut pairs: Vec<(usize, usize)> = vec![];
    for i in a0..a1 {
        let k = ka[i].as_str();
        if k.trim().len() < 2 { continue; }
        if let (Some(&(1, _)), Some(&(1, j))) = (ca.get(k), cb.get(k)) {
            pairs.push((i, j));
        }
    }
    // longest increasing subsequence on j (pairs are in increasing i)
    let mut tails: Vec<usize> = vec![];
    let mut prev: Vec<Option<usize>> = vec![None; pairs.len()];
    for (k, &(_, j)) in pairs.iter().enumerate() {
        let pos = tails.partition_point(|&t| pairs[t].1 < j);
        if pos > 0 { prev[k] = Some(tails[pos - 1]); }
        if pos == tails.len() { tails.push(k); } else { tails[pos] = k; }
    }
    let mut v = vec![];
    let mut cur = tails.last().copied();
    while let Some(k) = cur {
        v.push(pairs[k]);
        cur = prev[k];
    }
    v.reverse();
    v
}

/// The comparison key of one decompiled line: whitespace collapsed, every identifier passed through
/// `ident` (which maps a function name / sub_<VA> of one build to the name its counterpart has in
/// the other, so a call to the same function compares equal even though its address moved), and
/// when `mask` is set the remaining addresses (`dword_1823A0`, long hex constants) replaced by a
/// placeholder.
pub fn norm_line(line: &str, mask: bool, ident: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(line.len());
    let b = line.as_bytes();
    let mut i = 0;
    let mut space = false;
    while i < b.len() {
        let c = b[i];
        if c == b' ' || c == b'\t' {
            space = true;
            i += 1;
            continue;
        }
        if space && !out.is_empty() {
            out.push(' ');
        }
        space = false;
        if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || (b[i] == b':' && i + 1 < b.len() && b[i + 1] == b':') || (b[i] == b':' && i > 0 && b[i - 1] == b':')) {
                i += 1;
            }
            let id = &line[s..i];
            if let Some(r) = ident(id) {
                out.push_str(&r);
            } else if mask && is_addr_ident(id) {
                out.push_str(&id[..id.rfind('_').unwrap_or(0) + 1]);
                out.push('#');
            } else {
                out.push_str(id);
            }
            continue;
        }
        if c.is_ascii_digit() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            let num = &line[s..i];
            let long_hex = num.len() >= 7 && (num.starts_with("0x") || num.starts_with("0X"));
            if mask && long_hex { out.push_str("0x#"); } else { out.push_str(num); }
            continue;
        }
        out.push(c as char);
        if c >= 0x80 {
            // keep multi-byte characters intact
            out.pop();
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
    }
    out
}

/// `dword_1823A0B4`, `sub_180001000`, `off_...`, `g_1460FB0`: a name that is only an address.
pub fn is_addr_ident(id: &str) -> bool {
    let Some(u) = id.rfind('_') else { return false };
    let (pre, hex) = (&id[..u], &id[u + 1..]);
    hex.len() >= 4 && hex.bytes().all(|c| c.is_ascii_hexdigit()) && matches!(pre, "sub" | "byte" | "word" | "dword" | "qword" | "xmmword" | "off" | "unk" | "loc" | "g" | "stru" | "asc" | "flt" | "dbl" | "j_sub" | "nullsub" | "data" | "ptr")
}

// ---------------------------------------------------------------------------------------------
// behavioural evidence: equiv.py rows

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EqKind {
    /// Same behaviour on every tested input.
    Equivalent,
    /// Same except bits the ABI leaves undefined or nobody reads (upper return bits, an unused return).
    Modulo,
    /// A tested input produced a different result.
    Divergent,
    /// Could not be tested.
    Unknown,
}

pub fn eq_kind(cls: &str) -> EqKind {
    match cls {
        "eq" | "" => EqKind::Equivalent,
        c if c.starts_with('~') => EqKind::Modulo,
        "uncheckable" | "nounit" | "noreturn" | "skip" | "timeout" => EqKind::Unknown,
        _ => EqKind::Divergent,
    }
}

/// Plain words for an equivalence class.
pub fn eq_describe(cls: &str) -> String {
    let c = cls.trim_start_matches('~');
    let base = match c {
        "eq" | "" => "behaves the same on every tested input".to_string(),
        "ret" => "returns a different value (rax)".into(),
        "ret-upper" => "returns a different value in the upper half of rax".into(),
        "ret-upper-undef" => "same, except the upper return bits the ABI leaves undefined".into(),
        "ret-unused" => "same, except a return value the callers never read".into(),
        "ret-undef" => "same, except a return value one build leaves undefined".into(),
        "xmm0" => "returns a different floating-point value (xmm0)".into(),
        "mem" => "writes different memory".into(),
        "call-target" => "calls a different function".into(),
        "call-count" => "makes a different number of calls".into(),
        "fault-rebuilt" => "the rebuilt code faults where the original does not".into(),
        "fault-orig" => "the original faults where the rebuilt code does not".into(),
        "uncheckable" => "could not be tested (inputs not modelled)".into(),
        "nounit" => "no unit to test (not a function start in the rebuild)".into(),
        "noreturn" => "does not return (not compared)".into(),
        x if x.starts_with("call-arg-") => {
            let r = x.trim_start_matches("call-arg-");
            let (reg, upper) = match r.strip_suffix("-upper") { Some(r) => (r, true), None => (r, false) };
            format!("passes a different argument {} to a call{}", reg, if upper { " (upper bits only)" } else { "" })
        }
        x => format!("differs ({x})"),
    };
    if cls.starts_with('~') && !c.starts_with("ret-") {
        format!("same, except: {base}")
    } else {
        base
    }
}

#[derive(Clone, Debug)]
pub struct EqRow {
    pub cls: Box<str>,
    pub seeds: u32,
    /// Per-input outcome counts, most common first ("" = equal).
    pub classes: Vec<(Box<str>, u32)>,
    pub skips: Vec<(Box<str>, u32)>,
    pub detail: Box<str>,
    /// The example input, kept (as compact JSON text) only for rows that are not plainly equal.
    pub example: Option<Box<str>>,
}

pub struct EquivSet {
    pub label: String,
    pub rows: HashMap<u64, EqRow>,
    /// (class, count), most common first.
    pub counts: Vec<(String, usize)>,
}

impl EquivSet {
    pub fn summary(&self) -> String {
        let n = self.rows.len();
        let (mut eq, mut md, mut dv, mut un) = (0, 0, 0, 0);
        for r in self.rows.values() {
            match eq_kind(&r.cls) {
                EqKind::Equivalent => eq += 1,
                EqKind::Modulo => md += 1,
                EqKind::Divergent => dv += 1,
                EqKind::Unknown => un += 1,
            }
        }
        format!("{n} functions: {eq} equivalent, {md} equivalent except unused bits, {dv} differ, {un} not testable")
    }
}

fn counts_of(v: &Value) -> Vec<(Box<str>, u32)> {
    let mut c: Vec<(Box<str>, u32)> = v.as_object().map(|o| o.iter().map(|(k, n)| (k.as_str().into(), jnum(n).unwrap_or(0) as u32)).collect()).unwrap_or_default();
    c.sort_by(|a, b| b.1.cmp(&a.1));
    c
}

/// `tools/emit/equiv.py` JSONL: {rva, cls, seeds, classes{}, skips{}, unresolved[], detail?, example{seed, cls, detail, rax[A,B], calls[A,B], fault[A,B]}}.
pub fn parse_equiv(text: &str, label: &str) -> Result<EquivSet, String> {
    let mut rows = HashMap::new();
    let mut cc: HashMap<String, usize> = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let Ok(r) = serde_json::from_str::<Value>(line) else { continue };
        let Some(rva) = jnum(&r["rva"]) else { continue };
        let cls = r["cls"].as_str().unwrap_or("").to_string();
        *cc.entry(cls.clone()).or_default() += 1;
        let example = (eq_kind(&cls) != EqKind::Equivalent).then(|| r.get("example").filter(|e| !e.is_null()).map(|e| e.to_string().into_boxed_str())).flatten();
        let detail = r["detail"].as_str().or_else(|| r["example"]["detail"].as_str()).unwrap_or("").into();
        rows.insert(rva, EqRow { cls: cls.into(), seeds: jnum(&r["seeds"]).unwrap_or(0) as u32, classes: counts_of(&r["classes"]), skips: counts_of(&r["skips"]), detail, example });
    }
    if rows.is_empty() {
        return Err("no equivalence rows found (want equiv.py JSONL: {rva, cls, ...} per line)".into());
    }
    let mut counts: Vec<(String, usize)> = cc.into_iter().collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1));
    Ok(EquivSet { label: label.to_string(), rows, counts })
}

/// One line of an example's A-versus-B comparison, for the evidence panel.
#[derive(Clone, Debug, PartialEq)]
pub struct ExLine {
    pub what: String,
    pub a: String,
    pub b: String,
    pub differs: bool,
}

fn call_text(c: &Value) -> String {
    // [[kind, target], [args...]]
    let tgt = c[0].as_array().map(|t| t.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" ")).unwrap_or_default();
    let args: Vec<String> = c[1].as_array().map(|a| a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect()).unwrap_or_default();
    let mut args = args;
    while args.last().is_some_and(|x| x == "-") { args.pop(); }
    format!("{}({})", tgt.trim_start_matches("imp ").trim_start_matches("fn "), args.join(", "))
}

/// The example of an equivalence row as aligned A / B lines (return values, each call, faults).
pub fn example_lines(ex: &str) -> Vec<ExLine> {
    let Ok(v) = serde_json::from_str::<Value>(ex) else { return vec![] };
    let mut out = vec![];
    let pair = |k: &str| -> Option<(String, String)> {
        let a = v[k].as_array()?;
        let s = |x: &Value| x.as_str().map(String::from).unwrap_or_else(|| if x.is_null() { "-".into() } else { x.to_string() });
        Some((s(a.first()?), s(a.get(1)?)))
    };
    if let Some((a, b)) = pair("rax") { out.push(ExLine { what: "return (rax)".into(), differs: a != b, a, b }); }
    if let Some((a, b)) = pair("xmm0") { out.push(ExLine { what: "return (xmm0)".into(), differs: a != b, a, b }); }
    if let Some((a, b)) = pair("fault") { if a != "-" || b != "-" { out.push(ExLine { what: "fault".into(), differs: a != b, a, b }); } }
    let ca = v["calls"][0].as_array().cloned().unwrap_or_default();
    let cb = v["calls"][1].as_array().cloned().unwrap_or_default();
    for k in 0..ca.len().max(cb.len()).min(64) {
        let a = ca.get(k).map(call_text).unwrap_or_else(|| "(no call)".into());
        let b = cb.get(k).map(call_text).unwrap_or_else(|| "(no call)".into());
        out.push(ExLine { what: format!("call {}", k + 1), differs: a != b, a, b });
    }
    if let Some(d) = v["detail"].as_str().filter(|d| !d.is_empty()) {
        out.push(ExLine { what: "detail".into(), a: d.to_string(), b: String::new(), differs: true });
    }
    out
}

// ---------------------------------------------------------------------------------------------
// symeq

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SymVerdict {
    Equivalent,
    Divergent,
    Inconclusive,
    Error,
}

#[derive(Clone, Debug)]
pub struct SymEq {
    pub verdict: SymVerdict,
    /// The verdict line ("symbolic equivalence: DIVERGENT  (A 256 path(s), B 256, 1 matched)").
    pub head: String,
    /// Everything after it: the first differing path, formulas.
    pub body: String,
}

pub fn parse_symeq(out: &str, code: i32) -> SymEq {
    let head = out.lines().find(|l| l.contains("EQUIVALENT") || l.contains("DIVERGENT") || l.contains("INCONCLUSIVE")).unwrap_or("").trim().to_string();
    let verdict = if head.contains("DIVERGENT") || code == 7 {
        SymVerdict::Divergent
    } else if head.contains("INCONCLUSIVE") || code == 8 {
        SymVerdict::Inconclusive
    } else if head.contains("EQUIVALENT") {
        SymVerdict::Equivalent
    } else {
        SymVerdict::Error
    };
    let body: String = out.lines().skip_while(|l| l.trim() != head).skip(1).collect::<Vec<_>>().join("\n").trim().to_string();
    SymEq { verdict, head: if head.is_empty() { out.lines().last().unwrap_or("no verdict").to_string() } else { head }, body: if body.is_empty() && verdict == SymVerdict::Error { out.to_string() } else { body } }
}

// ---------------------------------------------------------------------------------------------
// name porting

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortStatus {
    /// B has no real name: the name will be written.
    New,
    /// B already carries this exact name.
    Same,
    /// B has a different real name: kept unless forced.
    Kept,
    /// B's real name would be replaced (force).
    Overwrite,
    /// A has no real name to give.
    NoName,
    /// A SUSPECT match: skipped unless the user includes suspects.
    Suspect,
}

impl PortStatus {
    pub fn label(self) -> &'static str {
        match self {
            PortStatus::New => "new",
            PortStatus::Same => "same",
            PortStatus::Kept => "kept (B named)",
            PortStatus::Overwrite => "overwrite",
            PortStatus::NoName => "A unnamed",
            PortStatus::Suspect => "suspect: skipped",
        }
    }
    pub fn writes(self) -> bool {
        matches!(self, PortStatus::New | PortStatus::Overwrite)
    }
}

#[derive(Clone, Debug)]
pub struct PortRow {
    pub a: u64,
    pub b: u64,
    pub name: String,
    pub b_name: String,
    pub conf: Conf,
    pub tier: u8,
    pub status: PortStatus,
}

/// Is this a name a person (or an import) gave, rather than an address placeholder?
pub fn real_name(f: &crate::model::Func) -> bool {
    f.named && !is_addr_ident(&f.name)
}

/// What porting A's names onto B would do for these pairs (the GUI's preview; the CLI's `--dry-run`
/// then confirms the counts against the store itself).
pub fn plan_port(c: &Corr, pairs: &[u32], a: &[crate::model::Func], b: &[crate::model::Func], force: bool, with_suspect: bool) -> Vec<PortRow> {
    let mut out = vec![];
    for &i in pairs {
        let Some(p) = c.pairs.get(i as usize) else { continue };
        let fa = func_of(a, p.a);
        let fb = func_of(b, p.b);
        let name = fa.filter(|f| real_name(f)).map(|f| f.name.clone()).unwrap_or_default();
        let b_name = fb.map(|f| f.name.clone()).unwrap_or_default();
        let b_real = fb.is_some_and(real_name);
        let status = if name.is_empty() {
            PortStatus::NoName
        } else if p.suspect && !with_suspect {
            PortStatus::Suspect
        } else if b_real && b_name == name {
            PortStatus::Same
        } else if b_real && !force {
            PortStatus::Kept
        } else if b_real {
            PortStatus::Overwrite
        } else {
            PortStatus::New
        };
        // A's own guess (shown `name?`) is ported as the bare name at low confidence, never with the `?`
        let guess = name.ends_with('?');
        let name = name.trim_end_matches('?').to_string();
        let conf = if guess { Conf::Low } else { confidence(c.kind, p) };
        let status = if status == PortStatus::Kept && b_name.trim_end_matches('?') == name { PortStatus::Same } else { status };
        out.push(PortRow { a: p.a, b: p.b, name, b_name, conf, tier: p.tier, status });
    }
    out
}

/// The `names import --from file` document for the rows that write, one per confidence (the verb
/// takes one `--confidence` per run). Each record's comment says where the name came from.
pub fn port_files(rows: &[PortRow], a_mod: &str, kind: CorrKind) -> Vec<(Conf, String, usize)> {
    let mut out = vec![];
    for conf in [Conf::High, Conf::Med, Conf::Low] {
        let items: Vec<Value> = rows.iter().filter(|r| r.status.writes() && r.conf == conf).map(|r| {
            serde_json::json!({
                "rva": format!("0x{:X}", r.b),
                "name": r.name,
                "kind": "func",
                "comment": format!("ported from {} +0x{:X} ({} tier {})", a_mod, r.a, match kind { CorrKind::BuildDiff => "builddiff", CorrKind::XDiff => "xdiff", CorrKind::XMatch => "xmatch" }, r.tier as char),
            })
        }).collect();
        if !items.is_empty() {
            let n = items.len();
            out.push((conf, Value::Array(items).to_string(), n));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Func;

    fn s(v: &[&str]) -> Vec<String> { v.iter().map(|x| x.to_string()).collect() }

    /// A real `builddiff haloreach.dll --a <Feb 2024> --b <current> --json` (29.7k of 33.5k matched), when present.
    #[test]
    fn real_builddiff_json_parses() {
        let p = dirs::home_dir().unwrap_or_default().join("work-bc1fd469/builds/feb24_vs_rel.json");
        let Ok(text) = std::fs::read_to_string(&p) else { eprintln!("skipped: {} not here", p.display()); return };
        let v: Value = serde_json::from_str(&text).unwrap();
        let c = parse_builddiff(&v, "builddiff").unwrap();
        assert_eq!((c.pairs.len(), c.changed, c.suspect, c.fn_a, c.fn_b), (29704, 719, 0, 33562, 33559));
        let tiers: std::collections::HashMap<u8, usize> = c.tiers.iter().copied().collect();
        assert_eq!((tiers[&b'N'], tiers[&b'S'], tiers[&b'H'], tiers[&b'P'], tiers[&b'T'], tiers[&b'C']), (3, 1524, 23844, 3502, 420, 411));
        assert_eq!((c.fn_a - c.by_a.len(), c.fn_b - c.by_b.len()), (3858, 3855)); // the CLI's onlyA / onlyB
        let p0 = &c.pairs[c.by_a[&0x8F3440] as usize];
        assert_eq!((p0.b, p0.tier, p0.changed, p0.insns_a, p0.insns_b), (0x8F3480, b'S', true, 1105, 1100));
        // the same document through "Load match file"
        assert_eq!(parse_match_file(&text, "file").unwrap().pairs.len(), 29704);
        // the lists over it: only-in-A / only-in-B from the function tables
        let f = |rva| Func { rva, size: 4, name: format!("sub_{rva:X}"), ..Default::default() };
        let mut fa: Vec<Func> = c.pairs.iter().map(|p| f(p.a)).collect();
        fa.push(f(0x7FFF_0000));
        fa.sort_by_key(|x| x.rva);
        let mut fb: Vec<Func> = c.pairs.iter().map(|p| f(p.b)).collect();
        fb.sort_by_key(|x| x.rva);
        fb.dedup_by_key(|x| x.rva);
        let dv = |_: &Pair| false;
        let cx = ListCtx { corr: &c, a_funcs: &fa, b_funcs: &fb, divergent: &dv };
        let n = |show| build_rows(&cx, &Filter { show, ..Default::default() }).len();
        assert_eq!((n(Show::Changed), n(Show::OnlyA), n(Show::OnlyB)), (719, 1, 0));
    }

    #[test]
    fn diff_aligns_and_pairs_changes() {
        let a = s(&["int f(int a)", "{", "  x = 1;", "  y = 2;", "  return x;", "}"]);
        let b = s(&["int f(int a)", "{", "  x = 1;", "  y = 3;", "  z = 4;", "  return x;", "}"]);
        let r = line_diff(&a, &b);
        let st = stats(&r);
        assert_eq!((st.same, st.changed, st.added, st.removed), (5, 1, 1, 0), "{r:?}");
        assert_eq!(r[3], DRow { a: Some(3), b: Some(3), op: Op::Change });
        assert_eq!(r[4], DRow { a: None, b: Some(4), op: Op::Add });
        assert_eq!(change_starts(&r), vec![3]);
        // every line of both sides appears exactly once, in order
        let la: Vec<u32> = r.iter().filter_map(|x| x.a).collect();
        let lb: Vec<u32> = r.iter().filter_map(|x| x.b).collect();
        assert_eq!(la, (0..a.len() as u32).collect::<Vec<_>>());
        assert_eq!(lb, (0..b.len() as u32).collect::<Vec<_>>());
    }

    #[test]
    fn big_diff_uses_anchors_and_stays_ordered() {
        let mut a = vec![];
        let mut b = vec![];
        for i in 0..4000 {
            a.push(format!("line {i}"));
            b.push(if i % 97 == 0 { format!("changed {i}") } else { format!("line {i}") });
        }
        b.insert(2000, "inserted".into());
        let r = line_diff(&a, &b);
        let la: Vec<u32> = r.iter().filter_map(|x| x.a).collect();
        let lb: Vec<u32> = r.iter().filter_map(|x| x.b).collect();
        assert_eq!(la.len(), a.len());
        assert_eq!(lb.len(), b.len());
        assert!(la.windows(2).all(|w| w[0] < w[1]) && lb.windows(2).all(|w| w[0] < w[1]));
        let st = stats(&r);
        assert_eq!(st.changed, 42, "{st:?}");
        assert_eq!(st.added, 1);
    }

    #[test]
    fn normalisation_maps_moved_calls_and_masks_addresses() {
        let id_b = |id: &str| (id == "sub_180A40440").then(|| "player_update".to_string());
        let none = |_: &str| None;
        let a = norm_line("  v3 = player_update(dword_1823A0B4, 0x1460FB0);", true, &none);
        let b = norm_line("  v3   = sub_180A40440(dword_14E2FB2C, 0x14E2FB2C);", true, &id_b);
        assert_eq!(a, b);
        assert_eq!(norm_line("x = 0x10;", true, &none), "x = 0x10;");
        assert!(is_addr_ident("sub_180001000") && !is_addr_ident("submit_all") && !is_addr_ident("my_func"));
    }

    fn corr() -> Corr {
        let pairs = vec![
            Pair { a: 0x10, b: 0x100, tier: b'S', changed: true, insns_a: 10, insns_b: 20, ..Default::default() },
            Pair { a: 0x20, b: 0x200, tier: b'H', insns_a: 10, insns_b: 10, ..Default::default() },
            Pair { a: 0x30, b: 0x300, tier: b'P', suspect: true, changed: true, insns_a: 5, insns_b: 50, ..Default::default() },
        ];
        Corr::build(CorrKind::BuildDiff, "t".into(), pairs, 4, 4)
    }

    fn funcs(v: &[(u64, &str, bool)]) -> Vec<Func> {
        v.iter().map(|&(rva, n, named)| Func { rva, size: 32, name: n.into(), named, ..Default::default() }).collect()
    }

    #[test]
    fn rows_filters_and_order() {
        let c = corr();
        let a = funcs(&[(0x10, "alpha", true), (0x20, "beta", true), (0x30, "sub_30", false), (0x40, "gone", true)]);
        let b = funcs(&[(0x100, "sub_100", false), (0x200, "beta", true), (0x300, "sub_300", false), (0x400, "fresh", true)]);
        let nodiv = |_: &Pair| false;
        let cx = ListCtx { corr: &c, a_funcs: &a, b_funcs: &b, divergent: &nodiv };
        let changed = build_rows(&cx, &Filter::default());
        assert_eq!(changed, vec![Row::Pair(0)], "changed only: unchanged and suspect pairs hidden");
        let all = build_rows(&cx, &Filter { show: Show::All, ..Default::default() });
        assert_eq!(all, vec![Row::Pair(2), Row::Pair(0), Row::Pair(1), Row::OnlyB(0x400), Row::OnlyA(0x40)]);
        assert_eq!(build_rows(&cx, &Filter { show: Show::Suspect, ..Default::default() }), vec![Row::Pair(2)]);
        assert_eq!(build_rows(&cx, &Filter { show: Show::Matched, tier: Some(b'H'), ..Default::default() }), vec![Row::Pair(1)]);
        assert_eq!(build_rows(&cx, &Filter { show: Show::All, text: "fresh".into(), ..Default::default() }), vec![Row::OnlyB(0x400)]);
        assert_eq!(build_rows(&cx, &Filter { show: Show::Matched, text: "0x200".into(), ..Default::default() }), vec![Row::Pair(1)]);
    }

    #[test]
    fn calls_marked_through_correspondence() {
        let c = corr();
        let (ma, mb) = mark_calls(&[0x10, 0x20, 0x99], &[0x100, 0x300, 0x77], &c);
        assert_eq!(ma, vec![CallMark::Matched(0x100), CallMark::Moved(0x200), CallMark::Unmatched]);
        assert_eq!(mb, vec![CallMark::Matched(0x10), CallMark::Moved(0x30), CallMark::Unmatched]);
    }

    #[test]
    fn port_plan_never_overwrites_unless_forced() {
        let c = corr();
        let a = funcs(&[(0x10, "alpha", true), (0x20, "beta", true), (0x30, "gamma", true)]);
        let b = funcs(&[(0x100, "sub_180000100", true), (0x200, "other", true), (0x300, "sub_300", false)]);
        let p = plan_port(&c, &[0, 1, 2], &a, &b, false, false);
        let st: Vec<PortStatus> = p.iter().map(|r| r.status).collect();
        assert_eq!(st, vec![PortStatus::New, PortStatus::Kept, PortStatus::Suspect]);
        let g = funcs(&[(0x10, "alpha?", true), (0x20, "beta", true), (0x30, "gamma", true)]);
        let pg = plan_port(&c, &[0], &g, &b, false, false);
        assert_eq!((pg[0].name.as_str(), pg[0].conf), ("alpha", Conf::Low), "a guess is ported bare, at low confidence");
        let p2 = plan_port(&c, &[0, 1, 2], &a, &b, true, true);
        assert_eq!(p2.iter().map(|r| r.status).collect::<Vec<_>>(), vec![PortStatus::New, PortStatus::Overwrite, PortStatus::New]);
        assert_eq!(p2[2].conf, Conf::Low, "a suspect match is a low-confidence name");
        let files = port_files(&p2, "a.exe", CorrKind::BuildDiff);
        assert_eq!(files.iter().map(|f| f.2).sum::<usize>(), 3);
        let v: Value = serde_json::from_str(&files[0].1).unwrap();
        assert!(v[0]["rva"].as_str().unwrap().starts_with("0x"));
    }

    #[test]
    fn parses_real_shapes() {
        let bd = r#"{"module":"m","fnA":3,"fnB":2,"matches":[{"a":"0x15428D0","b":"0xA40440","tier":"S","changed":true,"suspect":false,"insnsA":313,"insnsB":373}]}"#;
        let c = parse_match_file(bd, "x").unwrap();
        assert_eq!((c.kind, c.pairs[0].a, c.pairs[0].insns_b, c.fn_a), (CorrKind::BuildDiff, 0x15428D0, 373, 3));
        let xm = "{\"a\": 5833200, \"b\": 373376, \"a_name\": \"x\", \"b_name\": null, \"tier\": \"S\", \"score\": 1.7}\n{\"a\": 1, \"b\": 2, \"tier\": \"P\", \"score\": 0.5}\n";
        let c = parse_match_file(xm, "x").unwrap();
        assert_eq!((c.kind, c.pairs.len(), c.of_b(373376).map(|p| p.a)), (CorrKind::XMatch, 2, Some(5833200)));
        let sw = c.swapped();
        assert_eq!(sw.of_a(373376).map(|p| p.b), Some(5833200));
        let eq = "{\"rva\": 83400, \"cls\": \"ret\", \"seeds\": 16, \"classes\": {\"\": 11, \"ret\": 4}, \"skips\": {}, \"example\": {\"seed\": 6, \"cls\": \"ret\", \"detail\": \"\", \"rax\": [\"22FE30\", \"1\"], \"calls\": [[], []], \"fault\": [null, null]}}\n{\"rva\": 4096, \"cls\": \"eq\", \"seeds\": 16, \"classes\": {\"\": 16}}\n";
        let e = parse_equiv(eq, "e").unwrap();
        assert_eq!(e.rows.len(), 2);
        let r = &e.rows[&83400];
        assert_eq!(eq_kind(&r.cls), EqKind::Divergent);
        let ex = example_lines(r.example.as_deref().unwrap());
        assert_eq!(ex[0], ExLine { what: "return (rax)".into(), a: "22FE30".into(), b: "1".into(), differs: true });
        assert!(e.rows[&4096].example.is_none());
        assert_eq!(eq_kind("~ret-upper-undef"), EqKind::Modulo);
        assert!(eq_describe("call-arg-r8").contains("argument r8"));
        let sq = parse_symeq("symbolic equivalence: DIVERGENT  (A 7 path(s), B 1, 0 matched)\n\nfirst divergence:\nA has a path B does not\n", 7);
        assert_eq!(sq.verdict, SymVerdict::Divergent);
        assert!(sq.body.starts_with("first divergence"));
    }

    #[test]
    fn xdiff_json_is_its_own_kind() {
        let v: Value = serde_json::from_str(r#"{"module":"m","a":"aa","b":"bb","fnA":10,"fnB":12,"matched":2,"tierA":1,"tierP":1,
            "matches":[{"a":"0x5901F0","b":"0x5B280","tier":"A","score":0.636,"changed":false,"suspect":false,"insnsA":6,"insnsB":59},
                       {"a":"0x590200","b":"0x5B300","tier":"P","score":1.0,"changed":false,"suspect":false,"insnsA":3,"insnsB":4}]}"#).unwrap();
        let c = parse_builddiff(&v, "xdiff").unwrap();
        assert_eq!((c.kind, c.pairs.len(), c.fn_a, c.fn_b), (CorrKind::XDiff, 2, 10, 12));
        assert_eq!(confidence(c.kind, &c.pairs[0]), Conf::Med);
        assert_eq!(confidence(c.kind, &c.pairs[1]), Conf::Low);
        assert!(tier_label(CorrKind::XDiff, b'A').starts_with("anchor"));
    }

}
