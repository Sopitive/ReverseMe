//! All application state, independent of the window system (so tests can drive it).
use super::jobs::Jobs;
use super::slot::Slot;
use super::tabs::{TabKind, TableId, TableState};
use crate::model::detail::{Annotation, Related};
use crate::model::disasm::Disasm;
use crate::model::funcs::{Chips, GroupRow, ModuleData, Sort};
use crate::model::graph::Cfg;
use crate::model::history::History;
use crate::model::insnjson::InsnTable;
use crate::model::lex::Line;
use crate::model::linemap::{Emph, LineMap};
use crate::model::textsel::Selection;
use crate::model::tables::Table;
use crate::rm::RmError;
use crate::settings::Settings;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

#[derive(Default, Clone)]
pub struct DecompDoc {
    pub lines: Vec<Line>,
    pub text: String,
    pub max_cols: usize,
    /// For a line that opens a `{` block: the index of its closing line.
    pub folds: Vec<Option<usize>>,
    /// Each line as painted (indent + every token, notes included).
    pub plain: Vec<String>,
    /// Which instructions each line came from (`func --linemap`); None when the CLI could not say.
    pub linemap: Option<LineMap>,
    /// A first version: the functions this one calls are still being analysed, the complete text comes by itself.
    pub preview: bool,
}

impl DecompDoc {
    pub fn new(text: String, lines: Vec<Line>) -> DecompDoc {
        let max_cols = text.lines().map(|l| l.chars().count()).max().unwrap_or(0);
        let mut folds = vec![None; lines.len()];
        let mut stack: Vec<usize> = vec![];
        for (i, l) in text.lines().enumerate() {
            let t = l.trim();
            if t == "{" {
                stack.push(i);
            } else if t.ends_with('{') {
                stack.push(i);
            } else if t.starts_with('}') {
                if let Some(s) = stack.pop() {
                    // the header line is the one before a lone `{`
                    let head = if text.lines().nth(s).map(|x| x.trim() == "{").unwrap_or(false) && s > 0 { s - 1 } else { s };
                    folds[head] = Some(i);
                }
            }
        }
        let plain = lines.iter().map(|l| format!("{}{}", " ".repeat(l.indent), l.toks.iter().map(|t| t.text.as_str()).collect::<String>())).collect();
        DecompDoc { lines, text, max_cols, folds, plain, linemap: None, preview: false }
    }
    pub fn with_linemap(mut self, lm: Option<LineMap>) -> DecompDoc {
        self.linemap = lm;
        self
    }
}

pub struct DisasmDoc {
    pub d: Disasm,
    pub cfg: Cfg,
}

/// A list with more functions in it, waiting to take the place of the one it was made from (app/nearby.rs).
pub struct Grown {
    pub from: Arc<DisasmDoc>,
    pub to: Arc<DisasmDoc>,
    /// Rows that came in front.
    pub shift: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FnMode {
    Code,
    Asm,
    Split,
    Graph,
}

/// Which of the two code panes has the keyboard.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Pane {
    #[default]
    Code,
    Asm,
}

/// The linked selection between the decompiled C and the disassembly (see ui/link.rs).
#[derive(Default)]
pub struct LinkState {
    /// C lines highlighted because of the instructions selected in the disassembly.
    pub code_lines: HashMap<usize, Emph>,
    /// Disassembly items highlighted because of the C lines selected.
    pub asm_items: HashMap<usize, Emph>,
    /// Row (line / item index) the other pane should bring into view.
    pub scroll_code: Option<usize>,
    pub scroll_asm: Option<usize>,
    pub last_code: (crate::model::textsel::Pos, crate::model::textsel::Pos, bool),
    pub last_asm: (crate::model::textsel::Pos, crate::model::textsel::Pos, bool),
    /// Set by the pane under the pointer: the other pane shows a faint preview of what that maps to.
    pub hover_code_line: Option<usize>,
    pub hover_asm_item: Option<usize>,
    pub preview_code: HashMap<usize, Emph>,
    pub preview_asm: HashMap<usize, Emph>,
    /// Text for the status bar: what the selection maps to.
    pub status: String,
}

/// Where a code view stands. Kept with the function, not with the place it is drawn in, so that it is the same in Code
/// and in Split, after its tab was moved, and on coming back.
#[derive(Clone, Copy, Debug, Default)]
pub struct ViewPlace {
    /// The scroll area this was last applied to, and its row height.
    at: Option<(egui::Id, f32)>,
    /// First row on screen, and how many fit.
    pub row: f32,
    pub page: f32,
    pub x: f32,
    /// Columns to bring into view with the next jump.
    pub want_col: Option<(usize, usize)>,
}

impl ViewPlace {
    pub fn shows(&self, row: usize) -> bool { let r = row as f32; r >= self.row - 0.1 && r + 1.0 <= self.row + self.page + 0.1 }

    /// The scroll area for this frame: where it was, or at `want` when that row is out of view.
    pub fn apply(&mut self, mut area: egui::ScrollArea, here: egui::Id, rh: f32, cw: f32, size: egui::Vec2, want: Option<(usize, bool)>) -> egui::ScrollArea {
        self.page = size.y / rh;
        if self.at != Some((here, rh)) { area = area.scroll_offset(egui::vec2(self.x, self.row * rh)); self.at = Some((here, rh)); }
        if let Some((r, force)) = want {
            if force || !self.shows(r) { area = area.vertical_scroll_offset((r as f32 * rh - size.y / 3.0).max(0.0)); }
            if let Some((a, b)) = self.want_col.take() {
                let (a, b) = (a as f32 * cw, (b + 2) as f32 * cw);
                if a < self.x || b > self.x + size.x { area = area.horizontal_scroll_offset((b - size.x).max(0.0).min(a)); }
            }
        }
        area
    }
    /// The rows moved: put row `row` on top in the next frame.
    pub fn put(&mut self, row: f32) { self.row = row.max(0.0); self.at = None; }
    pub fn keep(&mut self, offset: egui::Vec2, rh: f32) { self.row = offset.y / rh; self.x = offset.x; }
}

pub struct FnState {
    pub assumption_input: String,
    pub inspection_anchor: Option<u64>,
    pub code_sel: Selection,
    pub asm_sel: Selection,
    pub focus: Pane,
    pub code_view: ViewPlace,
    pub asm_view: ViewPlace,
    /// The mode drawn last, and the view that has to be brought to the same place as the other after a change.
    pub drawn: Option<FnMode>,
    pub align: Option<Pane>,
    /// Ctrl+F: what was found in this function.
    pub hits: Option<std::rc::Rc<super::find::Hits>>,
    pub link: LinkState,
    pub insns: Slot<Arc<InsnTable>>,
    /// A copy waiting for the instruction table to load.
    pub pending_copy: Option<(crate::app::copy::CopyKind, Pane)>,
    /// The disassembly shows the bytes column.
    pub bytes_on: bool,
    /// The user's choice for the bytes column (None = automatic by pane width).
    pub bytes_pref: Option<bool>,
    /// An address inside this function that was asked for (Go to, a xref): placed on the instruction once the listing is loaded.
    pub pending_addr: Option<u64>,
    pub mode: FnMode,
    pub opts: crate::model::loaders::DecOpts,
    pub decomp: Slot<Arc<DecompDoc>>,
    pub decomp_key: String,
    /// The decompile as the CLI printed it; `decomp` is this with the number formats applied (app/numfmt.rs).
    pub decomp_raw: Option<Arc<DecompDoc>>,
    pub disasm: Slot<Arc<DisasmDoc>>,
    pub grown: Slot<Grown>,
    pub callers: Slot<Vec<Related>>,
    pub callees: Slot<Vec<Related>>,
    pub xrefs: Slot<Table>,
    pub strings: Slot<Table>,
    pub annot: Slot<Option<Annotation>>,
    pub types: Slot<String>,
    pub sel_line: Option<usize>,
    pub sel_item: Option<usize>,
    pub scroll_to_line: Option<usize>,
    pub collapsed: HashSet<usize>,
    pub search: String,
    pub show_hints: bool,
    pub hl_word: Option<String>,
    pub link_targets: Vec<u64>,
    pub link_lines: Vec<usize>,
}

impl FnState {
    pub fn new() -> FnState {
        FnState {
            assumption_input: String::new(),
            inspection_anchor: None,
            code_sel: Selection::default(),
            asm_sel: Selection::default(),
            focus: Pane::Code,
            code_view: ViewPlace::default(),
            asm_view: ViewPlace::default(),
            drawn: None,
            align: None,
            hits: None,
            decomp_raw: None,
            link: LinkState::default(),
            insns: Slot::Empty,
            pending_copy: None,
            bytes_on: true,
            bytes_pref: None,
            pending_addr: None,
            mode: FnMode::Code,
            opts: Default::default(),
            decomp: Slot::Empty,
            decomp_key: String::new(),
            disasm: Slot::Empty,
            grown: Slot::Empty,
            callers: Slot::Empty,
            callees: Slot::Empty,
            xrefs: Slot::Empty,
            strings: Slot::Empty,
            annot: Slot::Empty,
            types: Slot::Empty,
            sel_line: None,
            sel_item: None,
            scroll_to_line: None,
            collapsed: HashSet::new(),
            search: String::new(),
            show_hints: true,
            hl_word: None,
            link_targets: vec![],
            link_lines: vec![],
        }
    }
}

pub struct FuncListState {
    pub text: String,
    pub chips: Chips,
    pub sort: Sort,
    pub desc: bool,
    pub visible: Vec<u32>,
    pub dirty: bool,
    pub scroll_to: Option<u64>,
    /// Rows the list drew last frame (virtualised range, in the active view's index space). A
    /// `scroll_to` whose target is already inside this range does NOT re-scroll -- so clicking a
    /// visible row selects it without the list jumping to re-center it.
    pub last_range: std::ops::Range<usize>,
    /// Built only when `sort == Sort::Library`: the virtualised header+row sequence
    /// (`funclist::refresh`); empty otherwise.
    pub grouped: Vec<GroupRow>,
    /// Session-only (never persisted): library ids whose "Group by library" section is
    /// collapsed. 0 = game code, else `Func::lib`.
    pub collapsed_libs: HashSet<u8>,
    /// Session-only: class/namespace sections (Sort::Namespace) whose rows are collapsed, keyed by name.
    pub collapsed_ns: HashSet<String>,
}

pub struct RenameOp {
    pub rva: u64,
    pub old: String,
    pub new: String,
}

#[derive(Default)]
pub struct Overview {
    pub entries: Vec<(String, u64)>,
    pub top_strings: Vec<(String, u64)>,
    pub imports_by_dll: Vec<(String, u64)>,
}

pub struct Loaded {
    pub md: Arc<ModuleData>,
    pub names: Arc<HashMap<String, u64>>,
    pub list: FuncListState,
    pub tabs: Vec<TabKind>,
    pub active: usize,
    /// Tabs that can be seen now: the front one of every group (ui/dock.rs).
    pub in_view: Vec<TabKind>,
    /// (new, active before): the layout is to put the first beside the second.
    pub beside: Option<(TabKind, TabKind)>,
    pub fns: HashMap<u64, FnState>,
    pub history: History,
    pub find: super::find::FindBar,
    pub current: Option<u64>,
    pub tables: HashMap<TableId, TableState>,
    pub undo: Vec<RenameOp>,
    pub redo: Vec<RenameOp>,
    pub attribution: Slot<usize>,
    pub overview: Slot<Overview>,
    pub extra: super::extra::Extra,
    /// Decompile options are sticky across functions: a newly-opened FnState inherits these, and a
    /// checkbox change writes them back here (so Types/Devirt/... persist as you navigate).
    pub last_opts: crate::model::loaders::DecOpts,
}

pub enum Screen {
    Welcome,
    Opening { path: String, since: Instant, stage: String },
    Main(Box<Loaded>),
}

#[derive(Default)]
pub struct Dialogs {
    /// Patch dialog (assemble / bytes) and the Patches window (app/patches.rs).
    pub patch: Option<super::patches::PatchDlg>,
    pub patch_list: bool,
    pub goto: Option<String>,
    pub rename: Option<(u64, String)>,
    /// Rename a local/argument: (fn_rva, original var name, edit text).
    pub rename_local: Option<(u64, String, String)>,
    pub comment: Option<(u64, String)>,
    /// Xrefs to: the list window.
    pub xrefs: Option<XrefsDlg>,
    /// Set type: (what, edit text).
    pub set_type: Option<(crate::model::settype::TypeTarget, String)>,
    pub settings: bool,
    /// View > Appearance, and what went wrong with a theme file there.
    pub look: bool,
    /// Recompile > Library source, while it is open.
    pub library_sources: Option<super::libsrc::LibWin>,
    pub look_problem: Option<String>,
    pub help: bool,
    pub about: bool,
    pub palette: Option<super::palette::PaletteState>,
    pub reader: Option<super::palette::Reader>,
    pub outline: Option<super::languages::Outline>,
    pub error: Option<RmError>,
    pub locate: bool,
    pub focus_filter: bool,
    /// The function list has the keyboard: Ctrl+F is its filter then.
    pub list_focused: bool,
    pub copy_chooser: Option<CopyChooser>,
    pub import: Option<ImportDlg>,
    /// Compare > Compare two versions: the two files and the run that opens and matches them.
    pub compare: Option<super::compare_setup::CompareDlg>,
    /// File > Shared names (pool).
    pub pool: Option<super::pool::PoolDlg>,
    /// `;` on an instruction or a C line: comment that address.
    pub addr_comment: Option<super::comments::AddrCommentDlg>,
    /// The struct / union / enum editor (Types tab).
    pub type_edit: Option<super::typeedit::TypeEditDlg>,
}

/// The Xrefs to window (IDA's chooser): the rows, a filter and the selected row.
pub struct XrefsDlg {
    pub query: crate::model::xrefs::XrefQuery,
    pub rows: super::slot::Slot<Vec<crate::model::xrefs::XrefRow>>,
    pub filter: String,
    pub sel: usize,
}

/// Where an import reads from. IDA/Ghidra/PDB run the `import` verb; Map runs `names import-map`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ImportSource { Ida, Ghidra, Pdb, Map, Unity }

/// The File > Import symbols dialog: bring an existing database's / link map's / PDB's names, types,
/// prototypes and comments into the open module (runs `import` / `names import-map`; see docs/IMPORT.md).
#[derive(Clone)]
pub struct ImportDlg {
    pub source: ImportSource,
    pub path: String,     // the database / project / .pdb / .map path
    pub program: String,  // Ghidra program name (unused otherwise)
    pub dry_run: bool,     // preview only (default on)
    pub idalib: bool,      // IDA: force the idalib path (structs/unions, bitmask enums)
}
impl Default for ImportDlg {
    fn default() -> ImportDlg {
        ImportDlg { source: ImportSource::Ida, path: String::new(), program: String::new(), dry_run: true, idalib: false }
    }
}

/// The Ctrl+Shift+C window: pick a copy format for a pane with a live preview.
pub struct CopyChooser {
    pub pane: Pane,
    pub sel: usize,
}

pub struct Toast {
    pub text: String,
    pub at: Instant,
    pub bad: bool,
}

pub struct Core {
    pub crash_watch: super::crash_watch::CrashWatch,
    pub settings: Settings,
    pub cfg_dir: PathBuf,
    pub cli_version: String,
    pub verbs: HashSet<String>,
    pub jobs: Jobs,
    pub screen: Screen,
    pub dialogs: Dialogs,
    pub toasts: Vec<Toast>,
    pub log: Vec<String>,
    pub locate_text: String,
    pub help_state: super::helpview::HelpState,
    pub quit: bool,
    pub settings_dirty: bool,
    /// Text to hand to the system clipboard at the end of the frame.
    pub clipboard: Option<String>,
    /// The last Copy special entry (Ctrl+Alt+C repeats it).
    pub last_special: Option<crate::app::copy::CopyKind>,
    /// The other open modules, each with its whole state (tabs, selection, caches) kept as it was
    /// (`Screen::Main` holds the active one). Switching swaps a box: nothing is re-indexed or
    /// re-decompiled. In the order the module bar shows them, the active one excluded.
    pub parked: Vec<Box<Loaded>>,
    /// Where the active module sits in the module bar (0 = first), so switching keeps the order stable.
    pub active_slot: usize,
    /// A second (third...) file being opened while a module is on screen: the module stays usable and
    /// the module bar shows this until it is ready. (path, since, stage)
    pub opening_bg: Option<(String, Instant)>,
    /// The version-difference view (Compare): two open modules and what corresponds between them.
    pub diff: Option<Box<super::diff::DiffState>>,
    /// The Compare view is on screen instead of the active module's panes.
    pub show_diff: bool,
    /// The hex editor: any file, with or without a module open. On screen while `hexed.show`.
    pub hexed: super::hexed::HexEd,
    /// Team menu: the team server connection and its sync (app/team.rs).
    pub team: super::team::TeamState,
    /// Names other programs write while a file is open (app/names_watch.rs).
    pub names_watch: super::names_watch::NamesWatch,
}

impl Core {
    pub fn loaded(&mut self) -> Option<&mut Loaded> {
        if let Screen::Main(l) = &mut self.screen { Some(l) } else { None }
    }
    /// An open module by name, whether it is the one on screen or parked in the module bar. Job
    /// completions use this, so a result that lands after the user switched away still fills the
    /// right module's state (and is ready, not re-requested, when they switch back).
    pub fn module(&mut self, name: &str) -> Option<&mut Loaded> {
        if let Screen::Main(l) = &mut self.screen {
            if l.md.name == name {
                return Some(l);
            }
        }
        self.parked.iter_mut().find(|l| l.md.name == name).map(|b| &mut **b)
    }
    /// Read-only view of every open module in module-bar order: (name, is_active).
    pub fn open_modules(&self) -> Vec<(String, bool)> {
        let mut v: Vec<(String, bool)> = self.parked.iter().map(|l| (l.md.name.clone(), false)).collect();
        if let Screen::Main(l) = &self.screen {
            let at = self.active_slot.min(v.len());
            v.insert(at, (l.md.name.clone(), true));
        }
        v
    }
    /// The ModuleData of an open module (active or parked), for views that span two modules.
    pub fn module_data(&self, name: &str) -> Option<Arc<ModuleData>> {
        if let Screen::Main(l) = &self.screen {
            if l.md.name == name {
                return Some(l.md.clone());
            }
        }
        self.parked.iter().find(|l| l.md.name == name).map(|l| l.md.clone())
    }
    pub fn toast(&mut self, text: impl Into<String>) {
        self.toasts.push(Toast { text: text.into(), at: Instant::now(), bad: false });
    }
    pub fn fail(&mut self, e: RmError) {
        if e.cancelled {
            return;
        }
        self.log.push(format!("ERROR {}", e.report()));
        self.toasts.push(Toast { text: format!("{}  (click the status bar for details)", e.message), at: Instant::now(), bad: true });
        self.dialogs.error = Some(e);
    }
}
