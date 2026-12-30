//! Runs queued UI intents.
use super::action::Action;
use super::core::*;
use super::jobs::{Jobs, UiTask};
use super::tabs::TabKind;
use crate::rm::{Backend, Env};
use crate::settings::{Settings, StoreMode};
use std::sync::mpsc::Sender;

pub fn make_env(s: &Settings, exe: std::path::PathBuf) -> Env {
    Env {
        exe,
        root: s.project_dir.clone().into(),
        annot: (s.store_mode == StoreMode::Scratch).then(|| s.scratch_dir.clone().into()),
        timeout_secs: s.call_timeout_secs,
        extra: vec![
            ("REVERSEME_GHIDRA_HOME".into(), s.ghidra_home.clone()),
            ("REVERSEME_IDADIR".into(), s.ida_dir.clone()),
            ("REVERSEME_IDA_PYTHON".into(), s.ida_python.clone()),
        ],
    }
}

impl Core {
    pub fn new(settings: Settings, cfg_dir: std::path::PathBuf, tx: Sender<UiTask>, ctx: egui::Context) -> Core {
        let found = crate::rm::locate::find(&settings.reverseme_path);
        let (be, ver) = match found {
            Some((p, v)) => (Some(Backend::new(make_env(&settings, p))), v),
            None => (None, String::new()),
        };
        let jobs = Jobs::new(tx, ctx, be);
        let locate = jobs.be.is_none();
        let mut core = Core {
            crash_watch: Default::default(),
            settings,
            cfg_dir,
            cli_version: ver,
            verbs: Default::default(),
            jobs,
            screen: Screen::Welcome,
            dialogs: Dialogs { locate, ..Default::default() },
            toasts: vec![],
            log: vec![],
            locate_text: String::new(),
            help_state: Default::default(),
            quit: false,
            settings_dirty: false,
            clipboard: None,
            last_special: None,
            parked: vec![],
            active_slot: 0,
            opening_bg: None,
            diff: None,
            show_diff: false,
            hexed: Default::default(),
            team: Default::default(),
        };
        core.load_verbs();
        if core.jobs.be.is_some() { core.load_team(); }
        core
    }

    pub fn rebuild_backend(&mut self) {
        self.jobs.cancel_all();
        let found = crate::rm::locate::find(&self.settings.reverseme_path);
        self.jobs.be = found.as_ref().map(|(p, _)| Backend::new(make_env(&self.settings, p.clone())));
        self.cli_version = found.map(|(_, v)| v).unwrap_or_default();
        self.dialogs.locate = self.jobs.be.is_none();
        self.load_verbs();
    }

    fn load_verbs(&mut self) {
        self.jobs.spawn("Checking verbs", |be, c| {
            let t = be.cli(&["help"], c)?;
            Ok(t.lines().filter(|l| l.starts_with("  ") && !l.starts_with("   ")).filter_map(|l| l.split_whitespace().next().map(String::from)).collect::<std::collections::HashSet<_>>())
        }, |core, r| {
            if let Ok(v) = r {
                core.verbs = v;
            }
        });
    }

    pub fn apply(&mut self, a: Action, ctx: &egui::Context) {
        match a {
            Action::Goto(r) => self.goto(r),
            Action::OpenBeside(r) => self.open_beside(r),
            Action::GotoAddr(r) => self.goto(r),
            // The right panel's switch to Calls is UI-only state (ui::layout::UiMem), set by the
            // caller in layout.rs before this loop runs; here we just navigate like Goto.
            Action::ShowCallers(r) => self.goto(r),
            Action::OpenTab(t) => self.open_tab(t),
            Action::CloseTab(i) => {
                if let Some(l) = self.loaded() {
                    if i < l.tabs.len() && l.tabs.len() > 1 {
                        l.tabs.remove(i);
                        l.active = l.active.min(l.tabs.len() - 1);
                        if i < l.active {
                            l.active = l.active.saturating_sub(0);
                        }
                    }
                }
            }
            Action::Back => self.back(),
            Action::Forward => self.forward(),
            Action::BeginRename(r) => {
                let name = self.loaded().map(|l| l.md.name_of(r)).unwrap_or_default();
                self.dialogs.rename = Some((r, name));
            }
            Action::BeginRenameData(r, name) => {
                self.dialogs.rename = Some((r, name));
            }
            Action::BeginRenameLocal(fr, var) => {
                self.dialogs.rename_local = Some((fr, var.clone(), var));
            }
            Action::RenameLocal(fr, var, new) => self.rename_local(fr, var, new),
            Action::ShowXrefs(q) => self.show_xrefs(q),
            Action::OpenSearch(m) => {
                if let Some(l) = self.loaded() { l.extra.search.mode = m; l.extra.search.focus = true; }
                self.apply(Action::OpenTab(super::tabs::TabKind::Search), ctx);
            }
            Action::RunSearch => self.run_search(),
            Action::BeginSetType(t) => { let cur = t.current.clone(); self.dialogs.set_type = Some((t, cur)); }
            Action::SetType(t, ty) => self.set_type(t, ty, true),
            Action::Rename(r, n) => self.rename(r, n, true),
            Action::BeginComment(r) => self.dialogs.comment = Some((r, String::new())),
            Action::Comment(r, t) => self.set_comment(r, t),
            Action::BeginAddrComment(r) => self.begin_addr_comment(r),
            Action::Patch(a) => self.patch_act(a),
            Action::Yara(a) => self.yara_act(a),
            Action::Ai(a) => self.ai_act(a),
            Action::AddrComment(r, t) => self.set_addr_comment(r, t, true),
            Action::SetNumFmt(f, t, fmt) => self.set_number_format(f, t, fmt),
            Action::TypeEdit(a) => self.type_edit(a),
            Action::Undo => self.undo(),
            Action::Redo => self.redo(),
            Action::Reload(r) => self.reload_fn(r),
            Action::LoadTable(id) => self.load_table(id, true),
            Action::RunSql => self.run_sql(),
            Action::OpenProbe(r) => self.open_probe(r),
            Action::RunProbe(r) => self.run_probe(r),
            Action::ProbeReplay(i, path) => self.probe_replay(i, path),
            Action::OpenProbeBatch => self.open_probe_batch(),
            Action::RunProbeBatch => self.run_probe_batch(),
            Action::ReadHex(r) => self.read_hex(r),
            Action::ReadListing(r) => self.read_listing(r),
            Action::GrowListing(e) => self.grow_listing(e),
            Action::SetDataView(v) => self.set_data_view(v),
            Action::ReadFnTable(r) => self.read_fntable(r),
            Action::LoadCallGraph(r) => self.load_callgraph(r),
            Action::LoadSdk => self.load_sdk(),
            Action::LoadTriage => self.load_triage(),
            Action::LoadTypes(r) => self.load_types(r),
            Action::ToggleBookmark(r) => self.toggle_bookmark(r),
            Action::StickOpts(o) => { if let Some(l) = self.loaded() { l.last_opts = o; } }
            Action::OpenFile(p) => {
                let path = std::path::PathBuf::from(&p);
                self.dialogs.outline = super::languages::Outline::open(&p, self.jobs.be.as_ref().map(|be| be.env.clone()), ctx);
                if self.dialogs.outline.is_some() {
                    self.settings.add_recent(&p);
                    self.settings_dirty = true;
                } else if path.extension().and_then(|x| x.to_str()).is_some_and(|x| x.eq_ignore_ascii_case("dmp") || x.eq_ignore_ascii_case("mdmp")) {
                    self.launch_crash(path, false, ctx);
                } else {
                    self.crash_watch.active = None;
                    self.open_path(p);
                }
            }
            Action::Browse => {
                if let Some(p) = rfd::FileDialog::new().set_title("Open a program, library or source file").add_filter("All files", &["*"]).add_filter("Languages and bytecode", super::languages::EXTENSIONS).add_filter("Binaries", &["exe", "dll", "sys", "ocx", "efi", "xex"]).add_filter("Crash dumps", &["dmp", "mdmp"]).add_filter("Xbox 360 (xex)", &["xex"]).pick_file() {
                    self.apply(Action::OpenFile(p.to_string_lossy().into_owned()), ctx);
                }
            }
            Action::ReloadModule => self.reload_module(),
            Action::ShowImport => self.dialogs.import = Some(Default::default()),
            Action::Pool(a) => self.pool(a),
            Action::Team(a) => self.team_act(a),
            Action::RunImport(source, path, program, dry, idalib) => self.run_import(source, path, program, dry, idalib),
            Action::CloseModule => self.close_active_module(),
            Action::SwitchModule(k) => self.switch_module(k),
            Action::CycleModule(d) => self.cycle_module(d),
            Action::CloseModuleNamed(n) => self.close_module_named(&n),
            Action::Diff(d) => self.diff_act(d),
            Action::HexEd(h) => self.hex_act(h),
            Action::Recomp(a) => self.recomp_act(a),
            Action::SetMode(r, m) => {
                if let Some(st) = self.loaded().and_then(|l| l.fns.get_mut(&r)) {
                    st.mode = m;
                }
            }
            Action::Copy(t) => {
                let n = t.chars().count();
                ctx.copy_text(t);
                self.toast(format!("Copied {} characters", n));
            }
            Action::CopyLabeled(t, what) => self.put(t, what),
            Action::RefreshFunctions => {
                if let Some(l) = self.loaded() {
                    l.list.dirty = true;
                }
            }
            Action::Class(a) => self.class_act(a),
            Action::Lib(a) => self.libs_act(a),
            Action::ReadText => {
                self.dialogs.reader = self.loaded().and_then(|l| super::palette::Reader::capture(l));
                if self.dialogs.reader.is_none() { self.toast("Open a function and wait for its text to load"); }
            }
            Action::Palette => self.dialogs.palette = Some(Default::default()),
            Action::ShowHelp(k) => {
                self.dialogs.help = true;
                self.load_help_topics();
                if !k.is_empty() {
                    self.load_help_body(k);
                }
            }
            Action::SaveSettings => self.settings_dirty = true,
            Action::ShowSettings => self.dialogs.settings = true,
            Action::CopySpecial(k, p) => self.copy_special(k, p),
            Action::CopyDefault(p) => self.copy_default(p),
            Action::CopyRepeat(p) => self.repeat_special(p),
            Action::CopyToken(w, t, tg) => self.copy_token(w, t, tg),
            Action::ShowCopyChooser(p) => self.dialogs.copy_chooser = Some(super::core::CopyChooser { pane: p, sel: 0 }),
            Action::SelectAll(p) => {
                if let Some(l) = self.loaded() {
                    let md = l.md.clone();
                    if let Some(st) = l.current.and_then(|r| l.fns.get_mut(&r)) {
                        super::link::select_all(st, p, &md);
                    }
                }
            }
            Action::ShowInOther(p) => {
                if let Some(l) = self.loaded() {
                    let md = l.md.clone();
                    if let Some(st) = l.current.and_then(|r| l.fns.get_mut(&r)) {
                        super::link::show_in_other(st, p, &md);
                    }
                }
            }
            Action::ApplySettings => {
                self.settings_dirty = true;
                self.rebuild_backend();
            }
        }
    }

    pub fn toggle_bookmark(&mut self, rva: u64) {
        let Some(l) = self.loaded() else { return };
        let module = l.md.name.clone();
        let label = l.md.name_of(rva);
        let s = &mut self.settings;
        if let Some(i) = s.bookmarks.iter().position(|b| b.module == module && b.rva == rva) {
            s.bookmarks.remove(i);
        } else {
            s.bookmarks.push(crate::settings::Bookmark { module, rva, label });
        }
        self.settings_dirty = true;
    }

    pub fn is_bookmarked(&self, module: &str, rva: u64) -> bool {
        self.settings.bookmarks.iter().any(|b| b.module == module && b.rva == rva)
    }

    pub fn save_settings_now(&mut self) {
        if let Err(e) = self.settings.save(&self.cfg_dir) {
            self.log.push(format!("settings not saved: {e}"));
        }
        self.settings_dirty = false;
    }

    /// The pane that has the keyboard in the visible function tab.
    pub fn active_pane(&mut self) -> super::core::Pane {
        self.loaded().and_then(|l| l.current.and_then(|r| l.fns.get(&r))).map(|s| s.focus).unwrap_or_default()
    }

    pub fn tab_of_active(&mut self) -> Option<TabKind> {
        self.loaded().and_then(|l| l.tabs.get(l.active).copied())
    }
}
