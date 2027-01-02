//! UI intents: views push these while drawing; `Core::apply` runs them afterwards.
use super::copy::{CopyKind, TokenCopy};
use super::core::{FnMode, Pane};
use super::tabs::{TabKind, TableId};

#[derive(Clone, Debug)]
pub enum Action {
    Goto(u64),
    /// The function in a tab of its own beside the active one, so both can be read at once.
    OpenBeside(u64),
    /// Any address: the containing function, or the hex view for data.
    GotoAddr(u64),
    /// The disassembly of a function is scrolled near an end of its list: add its neighbours (true: those before it).
    GrowAsm(u64, bool),
    /// The caret went from one function (first) into a neighbour in the disassembly.
    EnterFn(u64, u64),
    /// Open the function and switch the right-side panel to Calls: the low-friction
    /// "who calls this" path from a function/member list row (one action, not open-then-switch).
    ShowCallers(u64),
    OpenTab(TabKind),
    CloseTab(usize),
    Back,
    Forward,
    BeginRename(u64),
    /// Open the rename dialog for a data/global address, seeded with its current name (rva, current_name).
    BeginRenameData(u64, String),
    /// Open the rename dialog for a local/argument variable (fn_rva, current_var_name).
    BeginRenameLocal(u64, String),
    /// Set a local/argument variable's name: (fn_rva, current_var_name, new_name).
    RenameLocal(u64, String, String),
    /// Open the Search tab in a mode (IDA Alt+B / Alt+I / Alt+T), and run the query typed there.
    OpenSearch(crate::model::search::Mode),
    RunSearch,
    /// Xrefs to (IDA X): open the list for an address (function / global / string) or a local of a function.
    ShowXrefs(crate::model::xrefs::XrefQuery),
    ReloadXrefs(crate::model::xrefs::XrefQuery),
    /// Set type (Y): open the dialog for a local / argument / return / global.
    BeginSetType(crate::model::settype::TypeTarget),
    /// Write it: `types <m> set-*` (an empty text clears the user type: `types unset`).
    SetType(crate::model::settype::TypeTarget, String),
    Rename(u64, String),
    BeginComment(u64),
    /// `;` on an instruction / a C line: open the comment dialog for that address (rva).
    BeginAddrComment(u64),
    Patch(super::patches::PatchAct),
    Yara(super::yara::YaraAct),
    Ai(super::ai::AiAct),
    /// Write an address comment (an empty text removes yours).
    AddrComment(u64, String),
    /// Show a number as a format (None / the same again: the default): (function rva, the number, format).
    /// The struct / union / enum editor (app/typeedit.rs).
    TypeEdit(super::typeedit::TypeEditAct),
    SetNumFmt(u64, super::numfmt::NumTarget, Option<crate::model::numfmt::Fmt>),
    Comment(u64, String),
    Undo,
    Redo,
    Reload(u64),
    /// A decompile-option checkbox changed: remember it as the sticky default for future functions.
    StickOpts(crate::model::loaders::DecOpts),
    LoadTable(TableId),
    RunSql,
    /// Open the Probe tab for a function (fault discovery, docs/PROBE.md).
    OpenProbe(u64),
    /// Run the probe with the current form (target function rva).
    RunProbe(u64),
    /// Replay one stored finding's case: (finding index, case file path).
    ProbeReplay(usize, String),
    /// Open the whole-module batch probe tab.
    OpenProbeBatch,
    /// Run the batch probe with the current batch form.
    RunProbeBatch,
    ReadHex(u64),
    /// Open the Data tab's listing at an address (RVA).
    ReadListing(u64),
    /// The listing was scrolled to its top (true) / bottom edge: read more around it.
    GrowListing(bool),
    /// Switch the Data tab between the listing and the hex view.
    SetDataView(super::extra::DataView),
    /// Read a data address as a table of function pointers (Hex view "function table" mode).
    ReadFnTable(u64),
    LoadCallGraph(u64),
    LoadSdk,
    LoadTriage,
    LoadTypes(u64),
    ToggleBookmark(u64),
    OpenFile(String),
    Browse,
    /// Re-read the open module from disk (pick up command-line changes), landing back on the current function.
    ReloadModule,
    /// Open the File > Import from IDA/Ghidra dialog.
    ShowImport,
    /// Run an import against the open module: (source, db/project/pdb/map path, ghidra program, dry-run, idalib).
    RunImport(super::core::ImportSource, String, String, bool, bool),
    CloseModule,
    SetMode(u64, FnMode),
    Copy(String),
    /// Copy text and say what it was in the toast ("24 bytes").
    CopyLabeled(String, String),
    RefreshFunctions,
    Palette,
    ReadText,
    ShowHelp(String),
    SaveSettings,
    ShowSettings,
    ApplySettings,
    /// Copy / Copy special on the selection of a pane.
    CopySpecial(CopyKind, Pane),
    /// Ctrl+C: the pane's default copy.
    CopyDefault(Pane),
    CopyRepeat(Pane),
    /// Copy special on a token: (what, token text, target RVA).
    CopyToken(TokenCopy, String, Option<u64>),
    ShowCopyChooser(Pane),
    SelectAll(Pane),
    /// Show the selection in the other view (C <-> disassembly): Tab.
    ShowInOther(Pane),
    /// The class association layer (Classes tab, assign dialog).
    Class(super::class_state::ClassAct),
    /// The Libraries tab (SDK member tables, name proposals).
    Lib(super::lib_state::LibAct),
    /// Module bar: show the module at this bar position (Alt+1..9, a click).
    SwitchModule(usize),
    /// Ctrl+Tab (+1) / Ctrl+Shift+Tab (-1): next / previous open module.
    CycleModule(i32),
    /// The module bar's x on a module.
    CloseModuleNamed(String),
    /// The Compare (version differences) view.
    Diff(super::diff::DiffAct),
    /// The hex editor (app/hexed.rs).
    HexEd(super::hexed::HexAct),
    Recomp(super::recomp::RecompAct),
    /// File > Shared names (pool): push / find / apply (app/pool.rs).
    Pool(super::pool::PoolAct),
    Team(super::team::TeamAct),
}
