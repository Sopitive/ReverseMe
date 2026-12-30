//! The Compare view (version differences between two modules; Compare two versions opens any two files as them): its state and the actions on it.
//! Loading happens in `diff_jobs.rs`; drawing in `ui/diff.rs`; the pure logic in `model/diff.rs`.
use super::core::*;
use super::slot::Slot;
use crate::model::detail::Related;
use crate::model::diff::*;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// One function's material for the comparison (either side), loaded on demand and cached while the
/// Compare view lives. Small on purpose: plain lines, not the lexed document the C view keeps.
#[derive(Default)]
pub struct SideData {
    pub text: Slot<Arc<Vec<String>>>,
    pub callees: Slot<Vec<Related>>,
    pub callers: Slot<Vec<Related>>,
    pub shape: Slot<Shape>,
}

/// The shape of one function from the analysis database.
#[derive(Clone, Debug, Default)]
pub struct Shape {
    pub size: u64,
    pub insns: u64,
    pub blocks: u64,
    pub calls: u64,
    pub strings: u64,
    pub consts: Option<u64>,
}

pub struct TextDiff {
    pub rows: Vec<DRow>,
    pub stats: DiffStats,
    pub starts: Vec<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum DetailTab {
    #[default]
    Code,
    Calls,
    Shape,
    Evidence,
}

pub struct PortState {
    /// Port the selected rows only (else every matched row the current filter shows).
    pub selected_only: bool,
    pub force: bool,
    pub with_suspect: bool,
    /// Write every name with this confidence instead of the per-match one.
    pub fixed_conf: Option<Conf>,
    pub rows: Vec<PortRow>,
    /// The CLI's own `--dry-run` report (per confidence group), once asked for.
    pub dry: Slot<String>,
    pub applied: Slot<String>,
    pub show: PortShow,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum PortShow {
    #[default]
    Writes,
    All,
}

pub struct DiffState {
    pub a_mod: String,
    pub b_mod: String,
    pub corr: Slot<Arc<Corr>>,
    /// Notes about the correspondence (where it came from, an orientation fix).
    pub note: String,
    pub filter: Filter,
    pub rows: Vec<Row>,
    pub rows_dirty: bool,
    pub sel: Option<Row>,
    pub multi: HashSet<Row>,
    pub anchor: Option<usize>,
    pub list_scroll_to: Option<usize>,
    pub tab: DetailTab,
    pub side: HashMap<(bool, u64), SideData>,
    pub tdiff: HashMap<(u64, u64), Slot<Arc<TextDiff>>>,
    /// Compare with addresses masked (a moved global still compares equal).
    pub mask_addrs: bool,
    pub cur_change: usize,
    pub code_scroll_to: Option<usize>,
    pub symeq: HashMap<(u64, u64), Slot<SymEq>>,
    pub symeq_dll_a: String,
    pub symeq_dll_b: String,
    pub symeq_map: String,
    pub symeq_effects: bool,
    /// Rebuild equivalence results, each for the module whose rvas it is keyed by.
    pub equiv: Vec<(String, Arc<EquivSet>)>,
    pub port: Option<PortState>,
    /// The builddiff --port confirmation is open.
    pub port_all_confirm: bool,
    pub port_all: Slot<String>,
}

impl DiffState {
    pub fn new(a: String, b: String) -> DiffState {
        DiffState {
            a_mod: a,
            b_mod: b,
            corr: Slot::Empty,
            note: String::new(),
            filter: Filter::default(),
            rows: vec![],
            rows_dirty: true,
            sel: None,
            multi: HashSet::new(),
            anchor: None,
            list_scroll_to: None,
            tab: DetailTab::Code,
            side: HashMap::new(),
            tdiff: HashMap::new(),
            mask_addrs: true,
            cur_change: 0,
            code_scroll_to: None,
            symeq: HashMap::new(),
            symeq_dll_a: String::new(),
            symeq_dll_b: String::new(),
            symeq_map: String::new(),
            symeq_effects: false,
            equiv: vec![],
            port: None,
            port_all_confirm: false,
            port_all: Slot::Empty,
        }
    }

    /// The matched pair the selection stands for (a, b), or a one-sided function.
    pub fn sel_pair(&self) -> Option<(Option<u64>, Option<u64>)> {
        let c = self.corr.ready()?;
        Some(match self.sel? {
            Row::Pair(i) => { let p = c.pairs.get(i as usize)?; (Some(p.a), Some(p.b)) }
            Row::OnlyA(a) => (Some(a), None),
            Row::OnlyB(b) => (None, Some(b)),
        })
    }

    /// Equivalence evidence for a function of module `m`, if any was loaded for it.
    pub fn equiv_of(&self, m: &str, rva: u64) -> Option<(&str, &EqRow)> {
        self.equiv.iter().filter(|(mm, _)| mm == m).find_map(|(_, s)| s.rows.get(&rva).map(|r| (s.label.as_str(), r)))
    }

    /// Behaviour differs for this pair: a divergent equivalence row on either side, or a DIVERGENT symeq.
    pub fn divergent(&self, p: &Pair) -> bool {
        let e = |m: &str, r: u64| self.equiv_of(m, r).is_some_and(|(_, x)| eq_kind(&x.cls) == EqKind::Divergent);
        e(&self.a_mod, p.a) || e(&self.b_mod, p.b) || self.symeq.get(&(p.a, p.b)).and_then(|s| s.ready()).is_some_and(|s| s.verdict == SymVerdict::Divergent)
    }

    /// Drop everything that depends on the correspondence (after a new one is loaded or the sides swap).
    pub fn reset_view(&mut self) {
        self.rows_dirty = true;
        self.sel = None;
        self.multi.clear();
        self.anchor = None;
        self.tdiff.clear();
        self.port = None;
        self.cur_change = 0;
    }

    /// Keep the per-function cache small: only the selected pair's entries survive a trim.
    pub fn trim_cache(&mut self) {
        if self.side.len() <= 96 {
            return;
        }
        let keep = self.sel_pair();
        self.side.retain(|(b, r), _| keep.is_some_and(|(ka, kb)| (!*b && ka == Some(*r)) || (*b && kb == Some(*r))));
        if self.tdiff.len() > 48 {
            self.tdiff.clear();
        }
    }
}

#[derive(Clone, Debug)]
pub enum DiffAct {
    /// Show the Compare view (creating it for the module on screen and the next open one).
    Open,
    /// Leave the Compare view for the module on screen.
    Close,
    Toggle,
    SetModules(String, String),
    Swap,
    RunBuildDiff,
    /// The Compare two versions dialog (pick any two files on disk).
    ShowSetup,
    /// Open both files of the dialog (as needed) and match them.
    StartCompare,
    CancelCompare,
    /// Load a correspondence (xmatch JSONL or saved builddiff JSON); None = ask with a file picker.
    LoadMatchFile(Option<String>),
    /// Load rebuild equivalence rows (equiv.py JSONL); None = ask with a file picker.
    LoadEquiv(Option<String>),
    Select(Row),
    /// Show this side's function in its module (false = A, true = B).
    OpenIn(bool, u64),
    RunSymEq,
    NextChange(i32),
    BeginPort,
    RefreshPort,
    PortDryRun,
    PortApply,
    ClosePort,
    PortAll,
}

impl Core {
    pub fn diff_act(&mut self, a: DiffAct) {
        match a {
            DiffAct::Open => self.diff_open(),
            DiffAct::Close => self.show_diff = false,
            DiffAct::Toggle => { if self.show_diff { self.show_diff = false } else { self.diff_open() } }
            DiffAct::SetModules(a, b) => {
                if a == b { self.toast("Pick two different modules to compare"); return; }
                let keep_equiv = self.diff.as_mut().map(|d| std::mem::take(&mut d.equiv)).unwrap_or_default();
                let mut d = DiffState::new(a, b);
                d.equiv = keep_equiv;
                self.diff = Some(Box::new(d));
                self.show_diff = true;
            }
            DiffAct::Swap => {
                let Some(d) = self.diff.as_mut() else { return };
                std::mem::swap(&mut d.a_mod, &mut d.b_mod);
                std::mem::swap(&mut d.symeq_dll_a, &mut d.symeq_dll_b);
                if let Some(c) = d.corr.ready().cloned() { d.corr = Slot::Ready(Arc::new(c.swapped())); }
                d.side = d.side.drain().map(|((b, r), v)| ((!b, r), v)).collect();
                d.symeq.clear();
                d.reset_view();
            }
            DiffAct::RunBuildDiff => self.run_builddiff(),
            DiffAct::ShowSetup => self.show_compare_setup(),
            DiffAct::StartCompare => self.start_compare(),
            DiffAct::CancelCompare => self.cancel_compare(),
            DiffAct::LoadMatchFile(p) => {
                let p = p.or_else(|| rfd::FileDialog::new().set_title("Load a function match file (xmatch JSONL or builddiff --json)").add_filter("Match files", &["jsonl", "json"]).add_filter("All files", &["*"]).pick_file().map(|p| p.to_string_lossy().into_owned()));
                if let Some(p) = p { self.load_match_file(p); }
            }
            DiffAct::LoadEquiv(p) => {
                let p = p.or_else(|| rfd::FileDialog::new().set_title("Load rebuild equivalence results (equiv.py JSONL)").add_filter("Equivalence rows", &["jsonl"]).add_filter("All files", &["*"]).pick_file().map(|p| p.to_string_lossy().into_owned()));
                if let Some(p) = p { self.load_equiv(p); }
            }
            DiffAct::Select(r) => {
                if let Some(d) = self.diff.as_mut() {
                    if d.sel != Some(r) {
                        d.sel = Some(r);
                        d.cur_change = 0;
                        d.code_scroll_to = Some(0);
                        d.trim_cache();
                    }
                }
            }
            DiffAct::OpenIn(b_side, rva) => {
                let Some(m) = self.diff.as_ref().map(|d| if b_side { d.b_mod.clone() } else { d.a_mod.clone() }) else { return };
                self.show_diff = false;
                if self.switch_module_by_name(&m) || self.loaded().is_some_and(|l| l.md.name == m) {
                    self.goto(rva);
                }
            }
            DiffAct::RunSymEq => self.run_symeq(),
            DiffAct::NextChange(step) => {
                let Some(d) = self.diff.as_mut() else { return };
                let Some((Some(a), Some(b))) = d.sel_pair() else { return };
                let Some(td) = d.tdiff.get(&(a, b)).and_then(|s| s.ready()).cloned() else { return };
                if td.starts.is_empty() { return; }
                let n = td.starts.len() as i32;
                d.cur_change = ((d.cur_change as i32 + step).rem_euclid(n)) as usize;
                d.code_scroll_to = Some(td.starts[d.cur_change]);
            }
            DiffAct::BeginPort => {
                let Some(d) = self.diff.as_mut() else { return };
                d.port = Some(PortState { selected_only: !d.multi.is_empty() || d.sel.is_some(), force: false, with_suspect: false, fixed_conf: None, rows: vec![], dry: Slot::Empty, applied: Slot::Empty, show: PortShow::Writes });
                self.refresh_port();
            }
            DiffAct::RefreshPort => self.refresh_port(),
            DiffAct::PortDryRun => self.port_run(true),
            DiffAct::PortApply => self.port_run(false),
            DiffAct::ClosePort => { if let Some(d) = self.diff.as_mut() { d.port = None; } }
            DiffAct::PortAll => self.port_all(),
        }
    }

    /// Compare: the module on screen against the next open one (or keep the current comparison).
    fn diff_open(&mut self) {
        let mods = self.open_modules();
        if self.diff.as_ref().is_some_and(|d| mods.iter().any(|(n, _)| *n == d.a_mod) && mods.iter().any(|(n, _)| *n == d.b_mod)) {
            self.show_diff = true;
            return;
        }
        if mods.len() < 2 {
            // not two modules open: pick the two files
            self.show_compare_setup();
            return;
        }
        let act = mods.iter().position(|(_, a)| *a).unwrap_or(0);
        let a = mods[act].0.clone();
        let b = mods[(act + 1) % mods.len()].0.clone();
        self.diff_act(DiffAct::SetModules(a, b));
    }

    /// The port preview: which names would be written, from the selection (or the filtered list).
    pub fn refresh_port(&mut self) {
        let (Some(ma), Some(mb)) = (self.diff.as_ref().and_then(|d| self.module_data(&d.a_mod)), self.diff.as_ref().and_then(|d| self.module_data(&d.b_mod))) else { return };
        let Some(d) = self.diff.as_mut() else { return };
        let Some(c) = d.corr.ready().cloned() else { return };
        let Some(ps) = d.port.as_mut() else { return };
        let mut idx: Vec<u32> = if ps.selected_only {
            let mut v: Vec<u32> = d.multi.iter().filter_map(|r| if let Row::Pair(i) = r { Some(*i) } else { None }).collect();
            if v.is_empty() { if let Some(Row::Pair(i)) = d.sel { v.push(i); } }
            v
        } else {
            d.rows.iter().filter_map(|r| if let Row::Pair(i) = r { Some(*i) } else { None }).collect()
        };
        idx.sort_unstable();
        let mut rows = plan_port(&c, &idx, &ma.funcs, &mb.funcs, ps.force, ps.with_suspect);
        if let Some(fc) = ps.fixed_conf { for r in rows.iter_mut() { r.conf = fc; } }
        ps.rows = rows;
        ps.dry = Slot::Empty;
    }
}
