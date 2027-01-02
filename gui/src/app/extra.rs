//! State of the smaller tools: hex view, SQL console, call graph, SDK map.
use super::slot::Slot;

/// One slot of a function-pointer table (`table` verb), for the Hex view's "function table" mode.
#[derive(Clone)]
pub struct FnSlot { pub idx: usize, pub rva: u64, pub name: String, pub gist: String, pub is_fn: bool }

/// How the Data tab shows an address: the listing (one row per data item, pointers named) or raw hex.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum DataView {
    #[default]
    Listing,
    Hex,
}

/// The Data tab's listing: a window of rows around the navigated address, grown on demand.
#[derive(Default)]
pub struct ListingState {
    pub doc: Slot<std::sync::Arc<crate::model::listing::ListingDoc>>,
    /// The navigated address (highlighted).
    pub focus: u64,
    /// The window being read (`[lo, hi)`), and the row to keep at the top when it is a grown window.
    pub lo: u64,
    pub hi: u64,
    pub keep_top: Option<u64>,
    /// Set when a new doc arrives: scroll so this RVA is in view (at the top for `keep_top`, a third down otherwise).
    pub scroll_to: Option<(u64, bool)>,
    /// The first row on screen (to anchor a grown window).
    pub top_rva: u64,
    /// The clicked row (for the inspector).
    pub sel: Option<u64>,
    /// Last frame's scroll offset: an edge row only reads more when the user moved the view onto it.
    pub prev_offset: f32,
}

#[derive(Default)]
pub struct HexState {
    /// Listing (default) or raw hex: the toggle at the top of the Data tab.
    pub view: DataView,
    pub listing: ListingState,
    pub addr_text: String,
    pub base: u64,
    pub bytes: Slot<Vec<u8>>,
    pub cursor: Option<usize>,
    /// The other end of a byte-range selection (cursor is the moving end).
    pub anchor: Option<usize>,
    pub size: usize,
    /// "Function table" mode: the data at `base` read as a table of function pointers (`table` verb).
    pub as_table: bool,
    pub fntable: Slot<Vec<FnSlot>>,
    pub fntable_base: u64,
}

impl HexState {
    /// Selected byte indices, ordered (a single byte when only the cursor is set).
    pub fn range(&self) -> Option<(usize, usize)> {
        let c = self.cursor?;
        let a = self.anchor.unwrap_or(c);
        Some((a.min(c), a.max(c)))
    }
}

#[derive(Default)]
pub struct SqlState {
    pub text: String,
    pub ts: super::tabs::TableState,
    pub history: Vec<String>,
    pub save_name: String,
    pub elapsed_ms: u128,
}

#[derive(Clone, Debug)]
pub struct CgNode {
    pub rva: u64,
    pub name: String,
    pub depth: u32,
    pub up: bool,
    /// Which library this function belongs to (`Func::lib`'s convention: 0 = game code,
    /// otherwise 1 + index into `ModuleData::libs`). `build_cg` only sees the raw `calltree`
    /// JSON, not `ModuleData`, so this starts at 0 and is filled in by `load_callgraph`'s
    /// completion callback, where `l.md` is available, right after the nodes are set.
    pub lib: u8,
}

#[derive(Default)]
pub struct CallGraphState {
    pub depth: u32,
    pub nodes: Slot<(Vec<CgNode>, Vec<(usize, usize)>)>,
    pub pan: (f32, f32),
    pub zoom: f32,
    pub loaded_key: (u64, u32),
}

#[derive(Clone, Debug)]
pub struct SdkRun {
    pub sdk: String,
    pub kind: String,
    pub members: u64,
    pub bytes: u64,
    pub runs: Vec<(u64, u64)>,
    pub verdict: String,
    pub seeds: u64,
    /// Formatted for display: "1.1.1c (probable)" / "7 (confirmed)" / "unknown" - never blank,
    /// so the Libraries list always shows something rather than falling back to `kind`.
    pub version: String,
    /// The `version.evidence` text from `sdk detect`, for a hover tooltip on the Version cell.
    pub version_evidence: String,
    /// `version.ref_dir`: the reference build version detection already matched against, if any
    /// (tier "probable" only). Used to default "Propose names"' reference field so the two
    /// features agree on which reference to use instead of silently using different ones.
    pub version_ref_dir: String,
}

#[derive(Default)]
pub struct SdkState {
    pub runs: Slot<Vec<SdkRun>>,
    pub residual: usize,
    pub total: usize,
}

#[derive(Default)]
pub struct Extra {
    pub hex: HexState,
    /// The References panel.
    pub refs: super::refs::Refs,
    pub sql: SqlState,
    pub cg: std::collections::HashMap<u64, CallGraphState>,
    pub sdk: SdkState,
    /// a Unity game's metadata file (app/unity.rs)
    pub unity: std::sync::OnceLock<Option<std::path::PathBuf>>,
    /// `reverseme triage <module> --json` (ui/triage.rs)
    pub triage: Slot<serde_json::Value>,
    /// `reverseme crypto <module> --json`, shown in the Triage tab
    pub crypto: Slot<serde_json::Value>,
    /// `yara scan <module> <rules> --json` (Triage tab) and the generated-rule window (app/yara.rs)
    pub yara_scan: Slot<serde_json::Value>,
    pub yara_gen: super::yara::YaraGen,
    /// the AI tab (app/ai.rs)
    pub ai: super::ai::AiState,
    pub bookmark_note: String,
    pub show_minimap: bool,
    pub classes: super::class_state::ClassesState,
    pub libs: super::lib_state::LibsState,
    pub search: SearchState,
    /// Set type edits, newest last, each with the rename-stack length when it was made (the class / sdk undo pattern).
    pub type_undo: Vec<(TypeOp, usize)>,
    pub type_redo: Vec<(TypeOp, usize)>,
    /// Address comments (`;` on an instruction / C line): (op, rename-stack mark), like the type stacks.
    pub comment_undo: Vec<(super::comments::CommentOp, usize)>,
    pub comment_redo: Vec<(super::comments::CommentOp, usize)>,
    /// Number formats (H / _ / R / B): (op, rename-stack mark).
    pub numfmt_undo: Vec<(super::numfmt::NumOp, usize)>,
    /// Which kind of edit each Ctrl+Z / Ctrl+Y step is, newest last: the stacks above are per kind, this is their
    /// order, so Ctrl+Z always undoes the most recent edit whatever its kind.
    pub edit_order: Vec<EditKind>,
    /// Struct / union / enum editor saves: the user type store before and after (app/typeedit.rs).
    pub types_undo: Vec<super::typeedit::TypesOp>,
    pub types_redo: Vec<super::typeedit::TypesOp>,
    pub redo_order: Vec<EditKind>,
    pub numfmt_redo: Vec<(super::numfmt::NumOp, usize)>,
    /// The Recompile tab (results folder, grades, filters).
    pub recomp: super::recomp::RecompState,
    /// The Probe tab (fault-discovery form + findings).
    pub probe: ProbeState,
    /// The whole-module batch probe tab.
    pub probe_batch: ProbeBatchState,
}

/// The Probe tab: the form, the current target, and the last run's findings.
pub struct ProbeState {
    /// Which function the findings are for (0 = none yet).
    pub target: u64,
    /// `--args` model, e.g. "rcx=buf:256,rdx=len:rcx" (empty = dc's inferred shapes).
    pub args: String,
    pub cases: u32,
    pub seed: u64,
    /// Step into direct in-image callees under strict memory (catches faults inside helpers).
    pub follow: bool,
    pub follow_depth: u32,
    /// Point a dereferenced input-buffer pointer field at a fresh child buffer and keep searching (pointer chasing).
    pub chase: bool,
    pub chase_depth: u32,
    pub report: Slot<crate::model::probe::Report>,
    pub elapsed_ms: u128,
    /// Replay output per finding index (shown inline under the row).
    pub replay: std::collections::HashMap<usize, Slot<String>>,
}

impl Default for ProbeState {
    fn default() -> Self {
        ProbeState { target: 0, args: String::new(), cases: 600, seed: 1, follow: true, follow_depth: 3, chase: true, chase_depth: 3, report: Slot::Empty, elapsed_ms: 0, replay: std::collections::HashMap::new() }
    }
}

/// The batch probe tab: filter/size form and the ranked per-function results.
pub struct ProbeBatchState {
    pub filter: String,
    pub min_size: u32,
    pub max_size: u32,
    pub max_fns: u32,
    pub cases: u32,
    pub follow_depth: u32,
    pub report: Slot<crate::model::probe::BatchReport>,
    pub elapsed_ms: u128,
}

impl Default for ProbeBatchState {
    fn default() -> Self {
        ProbeBatchState { filter: String::new(), min_size: 40, max_size: 400, max_fns: 100, cases: 300, follow_depth: 2, report: Slot::Empty, elapsed_ms: 0 }
    }
}

/// The Search tab: what is asked, how, and the hits.
pub struct SearchState {
    pub mode: crate::model::search::Mode,
    /// what the shown hits were searched as (the mode buttons may have moved on)
    pub ran: crate::model::search::Mode,
    pub text: String,
    pub hits: Slot<Vec<crate::model::search::Hit>>,
    pub sel: usize,
    pub focus: bool,
}

impl Default for SearchState {
    fn default() -> Self { SearchState { mode: crate::model::search::Mode::Bytes, ran: crate::model::search::Mode::Bytes, text: String::new(), hits: Slot::Empty, sel: 0, focus: true } }
}

/// One Set type edit: the user type before (None = none, `types unset` takes it back) and after (None = cleared).
#[derive(Clone)]
pub struct TypeOp {
    pub target: crate::model::settype::TypeTarget,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// The kinds of edit Ctrl+Z / Ctrl+Y step through (each keeps its own stack; `Extra::edit_order` orders them).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EditKind { Rename, Type, Comment, NumFmt, Class, Sdk, Types }

/// A new edit was made (not an undo / redo): log its kind and forget what could be redone.
pub fn record_edit(l: &mut super::core::Loaded, k: EditKind) {
    l.extra.edit_order.push(k);
    l.extra.redo_order.clear();
}
