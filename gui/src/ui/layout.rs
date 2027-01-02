//! The main window: menu, toolbar, panes, status/hint bar, dialogs.
use super::dock::Pane;
use super::side::SideTab;
use super::workspace::{Panel, Workspace};
use super::theme::pal;
use super::{bookmarks, callgraph, dialogs, fnview, funclist, helpwin, hex, overview, libs, palette, settings_win, shortcuts, side, sql, tables, welcome};
use crate::app::action::Action;
use crate::app::core::{Core, Screen};
use crate::app::tabs::{TabKind, TableId};
use egui::{Context, RichText};

#[derive(Default, Clone)]
pub struct UiMem {
    pub workspace: Workspace,
    pub docks: super::dock::Docks,
    pub front_doc: bool,
    /// The tab of the floating panel (a narrow window).
    pub side_tab: Option<SideTab>,
    /// Bring this side panel to the front.
    pub raise_side: Option<SideTab>,
    pub comment_buf: String,
    /// Console: show the raw ReverseMe server trace instead of the app activity log.
    pub console_server: bool,
}

pub fn draw(ctx: &Context, core: &mut Core, mem: &mut UiMem) {
    super::theme::apply(ctx, &core.settings);
    let mut acts: Vec<Action> = vec![];
    handle_drops(ctx, &mut acts);
    let close_panel = core.dialogs.outline.is_none() && mem.workspace.floating.is_some() && core.dialogs.reader.is_none() &&
        core.dialogs.palette.is_none() && !ctx.memory(|m| m.any_popup_open()) &&
        ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    if close_panel { mem.workspace.floating = None; }
    else if core.crash_watch.active.is_none() && !core.hexed.focused { shortcuts::handle(ctx, core, &mut acts); }   // the hex editor has its own keys (ui/hexedit.rs)
    if core.dialogs.outline.is_none() && !core.show_diff && matches!(core.screen, Screen::Main(_)) && core.dialogs.reader.is_none() && core.dialogs.palette.is_none()
        && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F11)) {
        mem.workspace.focus = !mem.workspace.focus;
        mem.workspace.floating = None;
    }
    if !core.hexed.show || core.show_diff { core.hexed.focused = false; }
    menu(ctx, core, mem, &mut acts);
    status(ctx, core, &mut acts);
    if core.show_diff && core.diff.is_none() { core.show_diff = false; }
    core.poll_crashes(ctx);
    super::crash_report::tabs(ctx, &mut core.crash_watch);
    match &core.screen {
        _ if core.crash_watch.active.is_some() => super::crash_report::show(ctx, &core.crash_watch),
        Screen::Main(_) if core.show_diff => diff_pane(ctx, core, &mut acts),
        Screen::Main(_) => main_panes(ctx, core, mem, &mut acts),
        _ if core.hexed.show => {   // no module: it has the window to itself
            core.hexed.focused = true;
            core.hexed.catalog = None;
            egui::CentralPanel::default().show(ctx, |ui| super::hexedit::show(ui, &mut core.hexed, true, &mut acts));
        }
        _ => {
            egui::CentralPanel::default().show(ctx, |ui| welcome::show(ui, core, &mut acts));
        }
    }
    super::classes::dialogs(ctx, core, &mut acts);
    dialogs::goto(ctx, core, &mut acts);
    dialogs::rename(ctx, core, &mut acts);
    dialogs::rename_local(ctx, core, &mut acts);
    dialogs::set_type(ctx, core, &mut acts);
    dialogs::comment(ctx, core, &mut acts);
    dialogs::addr_comment(ctx, core, &mut acts);
    dialogs::patch(ctx, core, &mut acts);
    dialogs::patch_list(ctx, core, &mut acts);
    dialogs::yara_rule(ctx, core, &mut acts);
    super::typeedit_dlg::show(ctx, core, &mut acts);
    dialogs::import(ctx, core, &mut acts);
    super::pooldlg::pool(ctx, core, &mut acts);
    super::team::window(ctx, core, &mut acts);
    core.team_tick();
    dialogs::compare_setup(ctx, core, &mut acts);
    dialogs::error(ctx, core, &mut acts);
    dialogs::about(ctx, core);
    super::copy_dialog::show(ctx, core, &mut acts);
    settings_win::settings(ctx, core, &mut acts);
    super::look_win::show(ctx, core);
    super::libsrc_win::show(ctx, core, &mut acts);
    settings_win::locate(ctx, core, &mut acts);
    palette::show(ctx, core, &mut acts);
    palette::reader(ctx, core);
    if core.dialogs.help {
        helpwin::show(ctx, core, &mut acts);
    }
    super::hexedit::questions(ctx, &mut core.hexed, &mut acts);
    toasts(ctx, core);
    super::languages::show(ctx, core);
    // ShowCallers wants the right panel on Calls; that is UI-only state (this frame's `mem`),
    // not part of Core, so it is handled here rather than in Core::apply.
    if acts.iter().any(|a| matches!(a, Action::ShowCallers(_))) {
        mem.side_tab = Some(SideTab::Calls);
        mem.raise_side = Some(SideTab::Calls);
        core.settings.set_side(SideTab::Calls, true);
        mem.workspace.reveal(Panel::Context);
    }
    if acts.iter().any(|a| matches!(a, Action::Goto(_) | Action::OpenBeside(_) | Action::GotoAddr(_) | Action::OpenTab(_))) {
        mem.workspace.floating = None;
        mem.front_doc = true;   // it may be behind the hex editor or a panel in the same place
    }
    for a in acts {
        core.apply(a, ctx);
    }
    if let Some(t) = core.clipboard.take() {
        ctx.copy_text(t);
    }
    core.ensure_visible();
    core.ensure_diff();
    core.tick_compare();
}

/// The Compare view fills the window (both modules' function lists would only crowd it).
fn diff_pane(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some(mut d) = core.diff.take() else { return };
    let (ma, mb) = (core.module_data(&d.a_mod), core.module_data(&d.b_mod));
    let cx = super::diff::Ctx { a: ma.as_deref(), b: mb.as_deref(), mods: core.open_modules().into_iter().map(|(n, _)| n).collect() };
    egui::CentralPanel::default().show(ctx, |ui| super::diff::show(ui, &mut d, &cx, acts));
    core.diff = Some(d);
}

fn handle_drops(ctx: &Context, acts: &mut Vec<Action>) {
    let files = ctx.input(|i| i.raw.dropped_files.clone());
    if let Some(p) = files.iter().filter_map(|f| f.path.clone()).next() {
        acts.push(Action::OpenFile(p.to_string_lossy().into_owned()));
    }
}

fn menu(ctx: &Context, core: &mut Core, mem: &mut UiMem, acts: &mut Vec<Action>) {
    let p = pal(ctx);
    let frame = egui::Frame::new().fill(p.bg).inner_margin(egui::Margin { left: 8, right: 8, top: 4, bottom: 0 });
    egui::TopBottomPanel::top("menu").frame(frame).show_separator_line(true).show(ctx, |ui| {
        ui.horizontal_wrapped(|ui| {
            let gap = ui.spacing().item_spacing.x;
            ui.spacing_mut().item_spacing.x = 14.0;
            ui.visuals_mut().button_frame = false; // menu titles read as text, like any desktop app's menu bar
            {
            // IDA's order (File, Edit, Jump, Search, View, Analysis, Options, Help) so the menus are where its users
            // reach for them; each command has one home here (Ctrl+K finds any of them by name)
            let have_module = matches!(core.screen, crate::app::core::Screen::Main(_));
            ui.menu_button("File", |ui| {
                if ui.button("Open...    Ctrl+O").clicked() { acts.push(Action::Browse); ui.close_menu(); }
                ui.menu_button("Hex editor", |ui| {
                    if ui.button("Open a file...").clicked() { acts.push(Action::HexEd(crate::app::hexed::HexAct::Browse)); ui.close_menu(); }
                    if ui.add_enabled(have_module, egui::Button::new("Open this module's file")).clicked() { acts.push(Action::HexEd(crate::app::hexed::HexAct::OpenModule)); ui.close_menu(); }
                    if ui.add_enabled(!core.hexed.files.is_empty(), egui::Button::new("Show it")).clicked() { acts.push(Action::HexEd(crate::app::hexed::HexAct::Show(true))); ui.close_menu(); }
                });
                ui.menu_button("Crash dumps", |ui| {
                    if ui.button("Analyze dump…").clicked() {
                        if let Some(p) = rfd::FileDialog::new().add_filter("Crash dump", &["dmp","mdmp"]).pick_file() {
                            core.launch_crash(p, false, ctx);
                        }
                        ui.close_menu();
                    }
                    if core.crash_running() {
                        if ui.button("Stop watching folder").clicked() { core.stop_crash_watch(); ui.close_menu(); }
                    } else {
                        if ui.button("Watch folder…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_folder() { core.launch_crash(p, true, ctx); }
                            ui.close_menu();
                        }
                        if ui.button("Choose module folder…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_folder() { core.crash_watch.modules = Some(p); }
                            ui.close_menu();
                        }
                        if ui.button("Use known crash cases…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().add_filter("Labeled cases", &["jsonl"]).pick_file() {
                                core.crash_watch.cases = Some(p);
                            }
                            ui.close_menu();
                        }
                        if core.crash_watch.cases.is_some() && ui.button("Clear known cases").clicked() {
                            core.crash_watch.cases = None;
                            ui.close_menu();
                        }
                    }
                    if ui.add_enabled(core.crash_watch.latest_watched.is_some(), egui::Button::new("Open latest watched dump")).clicked() {
                        if let Some(r) = core.crash_watch.latest_watched.clone() { core.crash_watch.open(r); }
                        ui.close_menu();
                    }
                });
                let recent: Vec<String> = core.settings.recent.iter().take(10).cloned().collect();
                ui.add_enabled_ui(!recent.is_empty(), |ui| {
                    ui.menu_button("Open recent", |ui| {
                        for r in &recent {
                            if ui.button(crate::util::file_name(r)).on_hover_text(r).clicked() { acts.push(Action::OpenFile(r.clone())); ui.close_menu(); }
                        }
                    });
                });
                if ui.add_enabled(have_module, egui::Button::new("Reload from disk   Ctrl+R")).on_hover_text("Re-read this module's names, types and comments from the store, picking up any command-line changes").clicked() { acts.push(Action::ReloadModule); ui.close_menu(); }
                if ui.add_enabled(have_module, egui::Button::new("Close this module")).on_hover_text("Close the module on screen; the other open modules stay").clicked() { acts.push(Action::CloseModule); ui.close_menu(); }
                ui.separator();
                if ui.add_enabled(have_module, egui::Button::new("Import symbols (IDA / Ghidra / PDB / map / Unity)...")).on_hover_text("Bring names, types, prototypes and comments from an IDA / Ghidra database, a PDB, or a linker map into the open module").clicked() { acts.push(Action::ShowImport); ui.close_menu(); }
                ui.separator();
                if ui.button("Quit").clicked() { core.quit = true; }
            });
            ui.menu_button("Edit", |ui| {
                if ui.button("Copy   Ctrl+C").clicked() { acts.push(Action::CopyDefault(core.active_pane())); ui.close_menu(); }
                ui.menu_button("Copy special", |ui| {
                    let pane = core.active_pane();
                    for k in if pane == crate::app::core::Pane::Asm { crate::app::copy::ASM } else { crate::app::copy::CODE } {
                        if *k != crate::app::copy::CopyKind::Text && ui.button(k.label()).clicked() { acts.push(Action::CopySpecial(*k, pane)); ui.close_menu(); }
                    }
                    ui.separator();
                    if ui.button("Choose a format with a preview...   Ctrl+Shift+C").clicked() { acts.push(Action::ShowCopyChooser(pane)); ui.close_menu(); }
                    if ui.button("Repeat the last special copy   Ctrl+Alt+C").clicked() { acts.push(Action::CopyRepeat(pane)); ui.close_menu(); }
                });
                if ui.button("Select all   Ctrl+A").clicked() { acts.push(Action::SelectAll(core.active_pane())); ui.close_menu(); }
                ui.separator();
                if ui.button("Undo   Ctrl+Z").clicked() { acts.push(Action::Undo); ui.close_menu(); }
                if ui.button("Redo   Ctrl+Y").clicked() { acts.push(Action::Redo); ui.close_menu(); }
                ui.separator();
                if ui.button("Assign function to class...   A").clicked() { acts.push(Action::Class(crate::app::class_state::ClassAct::BeginAssign(vec![]))); ui.close_menu(); }
                if core.verbs.contains("patch") {
                    ui.menu_button("Patch program", |ui| {
                        ui.label(RichText::new("Right-click an instruction to patch it").small().weak());
                        if ui.button("Patches...").clicked() { acts.push(Action::Patch(crate::app::patches::PatchAct::ShowList)); ui.close_menu(); }
                        if ui.button("Apply patches to a file...").clicked() { acts.push(Action::Patch(crate::app::patches::PatchAct::Apply)); ui.close_menu(); }
                    });
                }
            });
            ui.menu_button("Jump", |ui| {
                if ui.button("Jump to address...   G").clicked() { core.dialogs.goto = Some(String::new()); ui.close_menu(); }
                if ui.button("Search everywhere...   Ctrl+K").clicked() { acts.push(Action::Palette); ui.close_menu(); }
                ui.separator();
                if ui.button("Back   Alt+Left").clicked() { acts.push(Action::Back); ui.close_menu(); }
                if ui.button("Forward   Alt+Right").clicked() { acts.push(Action::Forward); ui.close_menu(); }
                let mods = core.open_modules();
                if mods.len() > 1 {
                    ui.separator();
                    ui.menu_button("Switch module", |ui| {
                        for (i, (n, a)) in mods.iter().enumerate() {
                            let key = if i < 9 { format!("   Alt+{}", i + 1) } else { String::new() };
                            if ui.add_enabled(!*a || core.show_diff, egui::Button::new(format!("{n}{key}"))).clicked() { acts.push(Action::Diff(crate::app::diff::DiffAct::Close)); acts.push(Action::SwitchModule(i)); ui.close_menu(); }
                        }
                        ui.label(RichText::new("Ctrl+Tab / Ctrl+Shift+Tab: next / previous").small());
                    });
                }
            });
            ui.menu_button("Search", |ui| {
                for (m, key) in [(crate::model::search::Mode::Bytes, "Alt+B"), (crate::model::search::Mode::Immediate, "Alt+I"), (crate::model::search::Mode::Strings, "Alt+T")] {
                    if ui.button(format!("{}...   {}", m.label(), key)).clicked() { acts.push(Action::OpenSearch(m)); ui.close_menu(); }
                }
                ui.separator();
                if ui.button("Search everywhere...   Ctrl+K").clicked() { acts.push(Action::Palette); ui.close_menu(); }
            });
            ui.menu_button("View", |ui| {
                // the subviews analysts open every day first; the specialist ones one level down (as IDA's Open subviews)
                const COMMON: [TableId; 7] = [TableId::Strings, TableId::Imports, TableId::Exports, TableId::Names, TableId::Segments, TableId::Types, TableId::Classes];
                ui.label(RichText::new("Open subview").small().weak());
                for id in COMMON {
                    if ui.button(id.title()).on_hover_text(id.help()).clicked() { acts.push(Action::OpenTab(TabKind::Table(id))); ui.close_menu(); }
                }
                if ui.button("Data (listing / hex)").clicked() { acts.push(Action::OpenTab(TabKind::Hex)); ui.close_menu(); }
                if ui.button("Bookmarks").clicked() { acts.push(Action::OpenTab(TabKind::Bookmarks)); ui.close_menu(); }
                ui.menu_button("More subviews", |ui| {
                    for id in TableId::ALL {
                        if COMMON.contains(&id) { continue; }
                        if matches!(id, TableId::Hermes) && !core.verbs.contains("hermes") { continue; }
                        if ui.button(id.title()).on_hover_text(id.help()).clicked() { acts.push(Action::OpenTab(TabKind::Table(id))); ui.close_menu(); }
                    }
                    ui.separator();
                    if ui.button("SQL console").clicked() { acts.push(Action::OpenTab(TabKind::Sql)); ui.close_menu(); }
                    if ui.button("Libraries").clicked() { acts.push(Action::OpenTab(TabKind::Sdk)); acts.push(Action::LoadSdk); ui.close_menu(); }
                    if core.verbs.contains("ai") && ui.button("AI").on_hover_text("Explain, name and ask questions with the model you choose").clicked() { acts.push(Action::OpenTab(TabKind::Ai)); ui.close_menu(); }
                    if core.verbs.contains("triage") && ui.button("Triage").on_hover_text("Hashes, signature, entropy, packer / compiler, anomalies").clicked() { acts.push(Action::OpenTab(TabKind::Triage)); ui.close_menu(); }
                });
                ui.separator();
                if ui.button("Read as text   Ctrl+Shift+U").clicked() { acts.push(Action::ReadText); ui.close_menu(); }
                ui.label(RichText::new("Panels").small().weak());
                let (left, right) = (core.settings.show_left, core.settings.show_right);
                if panel_boxes(ui, &mut core.settings) {
                    mem.workspace.focus = false;
                    for (panel, was, is) in [(Panel::Functions, left, core.settings.show_left), (Panel::Context, right, core.settings.show_right)] {
                        if is && !was { mem.workspace.reveal(panel); } else if was && !is && mem.workspace.floating == Some(panel) { mem.workspace.floating = None; }
                    }
                    core.settings_dirty = true;
                }
                if ui.button("Appearance...").on_hover_text("Themes, colours, corners and spacing").clicked() { core.dialogs.look = true; ui.close_menu(); }
                ui.checkbox(&mut mem.workspace.focus, "Focus mode   F11");
                if ui.add_enabled(!core.settings.layout.is_empty(), egui::Button::new("Reset window layout")).on_hover_text("Panels and tabs back to where they were at first. Drag a tab to move it; right-click it for more").clicked() { core.settings.layout.clear(); core.settings_dirty = true; mem.docks.reset(); ui.close_menu(); }
            });
            ui.menu_button("Analysis", |ui| {
                use crate::app::diff::DiffAct;
                ui.menu_button("Compare versions", |ui| {
                    if ui.button(RichText::new("Compare two versions (choose files)...").strong()).on_hover_text("Pick any two builds on disk (e.g. an older and a newer haloreach.dll), open them and match them with builddiff").clicked() { acts.push(Action::Diff(DiffAct::ShowSetup)); ui.close_menu(); }
                    let two = core.open_modules().len() >= 2;
                    if ui.add_enabled(two, egui::Button::new("Compare two open modules   Ctrl+Shift+D")).on_disabled_hover_text("Open a second file first (Ctrl+O)").clicked() { acts.push(Action::Diff(DiffAct::Open)); ui.close_menu(); }
                    let has = core.diff.is_some();
                    ui.separator();
                    if ui.add_enabled(has, egui::Button::new("Match with builddiff (x64)")).clicked() { acts.push(Action::Diff(DiffAct::Open)); acts.push(Action::Diff(DiffAct::RunBuildDiff)); ui.close_menu(); }
                    if ui.add_enabled(has, egui::Button::new("Load match file (xmatch / builddiff JSON)...")).clicked() { acts.push(Action::Diff(DiffAct::Open)); acts.push(Action::Diff(DiffAct::LoadMatchFile(None))); ui.close_menu(); }
                    if ui.add_enabled(has, egui::Button::new("Load equivalence results (equiv.py)...")).clicked() { acts.push(Action::Diff(DiffAct::Open)); acts.push(Action::Diff(DiffAct::LoadEquiv(None))); ui.close_menu(); }
                    if ui.add_enabled(has, egui::Button::new("Port names A -> B...   P")).clicked() { acts.push(Action::Diff(DiffAct::Open)); acts.push(Action::Diff(DiffAct::BeginPort)); ui.close_menu(); }
                    if ui.add_enabled(has, egui::Button::new("Swap A and B")).clicked() { acts.push(Action::Diff(DiffAct::Swap)); ui.close_menu(); }
                });
                if ui.add_enabled(have_module, egui::Button::new("Recompile and verify")).on_hover_text("How much recompiles to a stable function; review and grade the rest").clicked() { acts.push(Action::OpenTab(TabKind::Recompile)); ui.close_menu(); }
                ui.separator();
                if ui.add_enabled(have_module, egui::Button::new("Shared names (pool)...")).on_hover_text("Push this module's names to a pool folder, or take names other builds and binaries have for the same code").clicked() { acts.push(Action::Pool(crate::app::pool::PoolAct::Show)); ui.close_menu(); }
            });
            super::team::menu(ui, core, acts);
            ui.menu_button("Options", |ui| {
                if ui.button("Settings...").clicked() { core.dialogs.settings = true; ui.close_menu(); }
            });
            ui.menu_button("Help", |ui| {
                if ui.button("Help and shortcuts   F1").clicked() { acts.push(Action::ShowHelp("shortcuts".into())); ui.close_menu(); }
                if cfg!(target_os = "linux") && ui.button("Add to the app menu").on_hover_text("Puts ReverseMe and its icon in your desktop's menu and taskbar, for you only. Reopen the window to see it there.").clicked() {
                    add_to_menu(core);
                    ui.close_menu();
                }
                if ui.button("About").clicked() { core.dialogs.about = true; ui.close_menu(); }
            });
            }
            ui.visuals_mut().button_frame = true;
            ui.spacing_mut().item_spacing.x = gap;
            // the open modules, as tabs next to the menus
            super::modbar::inline(ui, core, acts);
            if !matches!(core.screen, Screen::Main(_)) || core.show_diff {
                if ui.button("Search   Ctrl+K").clicked() { acts.push(Action::Palette); }
            }
        });
    });
}

/// Looks like a search box, opens the Search-everywhere palette (Ctrl+K): the one place to find anything.
pub(super) fn search_field(ui: &mut egui::Ui, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let size = egui::vec2(ui.available_width().min(310.0), ui.spacing().interact_size.y);
    let (r, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Search everywhere"));
    let fill = if resp.hovered() { p.hover_bg } else { p.surface };
    ui.painter().rect(r, p.r(6), fill, egui::Stroke::new(if resp.has_focus() {2.0_f32} else {1.0_f32}, if resp.has_focus() { p.accent } else if resp.hovered() { p.border_strong } else { p.border }), egui::StrokeKind::Inside);
    let fs = egui::TextStyle::Body.resolve(ui.style()).size - 1.0;
    super::widgets::paint_icon(ui.painter(), egui::Rect::from_center_size(egui::pos2(r.left() + 16.0, r.center().y), egui::vec2(18.0, 18.0)), super::widgets::Icon::Search, p.muted);
    ui.painter().text(egui::pos2(r.left() + 30.0, r.center().y), egui::Align2::LEFT_CENTER, if r.width() < 48. + 14. * fs { "Search" } else { "Search everything\u{2026}" }, egui::FontId::proportional(fs), p.muted);
    ui.painter().text(egui::pos2(r.right() - 9.0, r.center().y), egui::Align2::RIGHT_CENTER, "Ctrl K", egui::FontId::monospace(fs - 2.0), p.faint);
    if resp.on_hover_text("Search everywhere (Ctrl+K)").clicked() { acts.push(Action::Palette); }
}

fn status(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let p0 = pal(ctx);
    egui::TopBottomPanel::bottom("status").frame(egui::Frame::new().fill(p0.bg).inner_margin(egui::Margin { left: 10, right: 10, top: 3, bottom: 3 })).show(ctx, |ui| {
        let p = pal(ui.ctx());
        // the right-hand items first; the message on the left gets the room they leave
        let size = egui::vec2(ui.available_width(), 22.0);
        ui.allocate_ui_with_layout(size, egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let store_tip = format!("Store: {}\n{}\nChange the store in Settings.", core.store_path(), core.store_sync_hint());
            let real = core.store_label() == "project";
            if core.hexed.focused { super::widgets::badge(ui, "Save writes the file itself", p.lib).on_hover_text("The hex editor changes files on disk when you press Save; the version that was there first is kept as .bak"); }
            else { super::widgets::badge(ui, if real { "Edits save to the project" } else { "Edits save to a scratch copy" }, if real { p.lib } else { p.good }).on_hover_text(store_tip); }
            super::team::badge(ui, core, acts);
            let busy: Vec<String> = core.jobs.busy().iter().map(|j| j.label.to_string()).collect();
            if !busy.is_empty() && ui.small_button("Cancel").clicked() { core.jobs.cancel_all(); }
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                if let Some(j) = busy.last() {
                    ui.add(egui::Spinner::new().size(14.0));
                    let label = format!("{}{}", j, if busy.len() > 1 { format!(" (+{} more)", busy.len() - 1) } else { String::new() });
                    ui.add(egui::Label::new(&label).truncate()).on_hover_text(label);
                } else if let Some(e) = core.dialogs.error.clone() {
                    if ui.add(egui::Label::new(RichText::new(format!("Last problem: {}", e.message)).color(p.bad)).truncate().sense(egui::Sense::click())).on_hover_text("Click for the details").clicked() { core.dialogs.error = Some(e); }
                } else {
                    match hint(core) {
                        Hint::Keys(k) => {
                            let scale = (egui::TextStyle::Body.resolve(ui.style()).size / 16.).max(1.);
                            let room = ui.available_width() / scale;
                            let mut used = 0.;
                            let v: Vec<(&str, &str)> = k.iter().take_while(|(a, b)| {
                                used += 41. + (a.chars().count() + b.chars().count()) as f32 * 7.5;
                                used < room
                            }).map(|(a, b)| (a.as_str(), *b)).collect();
                            super::widgets::kbd_hints(ui, &v)
                        }
                        Hint::Text(t) => { ui.add(egui::Label::new(RichText::new(&t).color(p.muted)).truncate()).on_hover_text(t); }
                    }
                }
            });
        });
    });
}

enum Hint {
    Keys(Vec<(String, &'static str)>),
    Text(String),
}

/// Status-bar shortcut hints, written with the keys of the active keymap (Settings > Keys).
fn hint(core: &mut Core) -> Hint {
    use super::keys::{label, Cmd};
    let km = core.settings.keymap;
    let k = |s: &str| s.to_string();
    if core.hexed.focused { return Hint::Keys(vec![(k("Tab"), "hex / text"), (k("Ins"), "insert"), (k("Ctrl+F"), "find"), (k("F3"), "next"), (k("Ctrl+G"), "go to"), (k("Ctrl+Z"), "undo"), (k("Ctrl+S"), "save")]); }
    match core.tab_of_active() {
        Some(TabKind::Function(r)) => {
            let link = core.loaded().and_then(|l| l.fns.get(&r)).map(|s| s.link.status.clone()).unwrap_or_default();
            if link.is_empty() {
                Hint::Keys(vec![(label(km, Cmd::Rename), "rename"), (label(km, Cmd::SetType), "set type"), (k(";"), "comment"), (label(km, Cmd::Xrefs), "xrefs"), (k("G"), "go to"), (k("1-4"), "views"), (k("Tab"), "other view"), (k("Alt+Left"), "back"), (k("Ctrl+K"), "search")])
            } else {
                Hint::Text(link)
            }
        }
        Some(TabKind::Recompile) => Hint::Keys(vec![(k("V"), "verified"), (k("F"), "needs fix"), (k("U"), "clear grade"), (k("\u{2191}\u{2193}"), "next / previous"), (k("Enter"), "open function")]),
        Some(_) => Hint::Keys(vec![(k("Double-click"), "open"), (k("Ctrl+K"), "search"), (k("G"), "go to")]),
        None => Hint::Keys(vec![(k("Ctrl+O"), "open a file"), (k("F1"), "help")]),
    }
}

fn toasts(ctx: &Context, core: &mut Core) {
    core.toasts.retain(|t| t.at.elapsed().as_secs() < 5);
    if core.toasts.is_empty() { return; }
    egui::Area::new("toasts".into()).anchor(egui::Align2::RIGHT_BOTTOM, [-12.0, -40.0]).show(ctx, |ui| {
        for t in &core.toasts {
            let p = pal(ui.ctx());
            egui::Frame::popup(ui.style()).show(ui, |ui| { ui.colored_label(if t.bad { p.bad } else { p.text }, &t.text); });
        }
    });
    ctx.request_repaint_after(std::time::Duration::from_millis(500));
}

/// What the dock's tabs show, and what was asked of it while drawing.
struct Viewer<'a> {
    hexed: &'a mut crate::app::hexed::HexEd,
    l: &'a mut crate::app::core::Loaded,
    settings: &'a mut crate::settings::Settings,
    comment_buf: &'a mut String,
    console_server: &'a mut bool,
    log: &'a mut Vec<String>,
    server_log: Vec<String>,
    tools: Option<&'a std::path::Path>,
    focus_filter: bool,
    acts: &'a mut Vec<Action>,
    moves: Vec<(Pane, Move)>,
}

#[derive(Clone, Copy)]
enum Move { Split(egui_dock::Split), Window }

impl egui_dock::TabViewer for Viewer<'_> {
    type Tab = Pane;
    fn id(&mut self, t: &mut Pane) -> egui::Id { egui::Id::new(("pane", &self.l.md.name, *t)) }
    fn title(&mut self, t: &mut Pane) -> egui::WidgetText {
        let full = pane_title(self.l, *t);
        if full.chars().count() > 26 { (full.chars().take(25).collect::<String>() + "\u{2026}").into() } else { full.into() }
    }
    fn on_tab_button(&mut self, t: &mut Pane, r: &egui::Response) {
        r.clone().on_hover_text(match *t { Pane::Side(x) => format!("{}\nDrag to move it, right-click for more", x.about()), t => pane_title(self.l, t) });
    }
    fn ui(&mut self, ui: &mut egui::Ui, t: &mut Pane) {
        // a view wider than its pane is cut at the pane's edge
        ui.set_clip_rect(ui.clip_rect().intersect(ui.max_rect().expand(4.0)));
        // every scroll position / widget id below is per module, so switching modules keeps each one's place
        let key = self.l.md.name.clone();
        ui.push_id(("module", key), |ui| match *t {
            Pane::Functions => funclist::show(ui, self.l, &mut self.settings.hide_library, &mut self.focus_filter, self.acts),
            Pane::Side(t) => side::panel(ui, self.l, t, self.comment_buf, self.acts),
            Pane::Console => console(ui, self.console_server, self.log, &self.server_log),
            Pane::Refs => super::refs::show(ui, self.l, self.acts),
            Pane::HexEd => super::hexedit::show(ui, self.hexed, false, self.acts),
            Pane::Doc(k) => document(ui, self.l, k, self.settings, self.tools, self.acts),
            Pane::Documents | Pane::Context => {}
        });
    }
    /// The side panels share a narrow place: they are hidden from the menu, so that all their names fit.
    fn closeable(&mut self, t: &mut Pane) -> bool { match t { Pane::Doc(_) => self.l.tabs.len() > 1, Pane::Side(_) => false, _ => true } }
    /// Closing changes what is open; the layout follows in the next frame.
    fn on_close(&mut self, t: &mut Pane) -> bool {
        match *t {
            Pane::Functions => self.settings.show_left = false,
            Pane::Side(t) => self.settings.set_side(t, false),
            Pane::Console => self.settings.show_bottom = false,
            Pane::Refs => self.settings.show_refs = false,
            Pane::HexEd => self.acts.push(Action::HexEd(crate::app::hexed::HexAct::Show(false))),
            Pane::Doc(k) => if let Some(i) = self.l.tabs.iter().position(|x| *x == k) { self.acts.push(Action::CloseTab(i)); },
            Pane::Documents | Pane::Context => {}
        }
        false
    }
    fn context_menu(&mut self, ui: &mut egui::Ui, t: &mut Pane, _: egui_dock::SurfaceIndex, _: egui_dock::NodeIndex) {
        use egui_dock::Split;
        for (label, m) in [("Move to the right", Move::Split(Split::Right)), ("Move to the left", Move::Split(Split::Left)), ("Move below", Move::Split(Split::Below)), ("Move above", Move::Split(Split::Above)), ("Float in its own window", Move::Window)] {
            if ui.button(label).clicked() { self.moves.push((*t, m)); ui.close_menu(); }
        }
        if let Pane::Side(x) = *t { if ui.button(format!("Hide {}", x.title())).clicked() { self.settings.set_side(x, false); ui.close_menu(); } }
        if !matches!(t, Pane::Doc(_)) {   // choose the panels right where they are
            ui.separator();
            ui.label(RichText::new("Panels").small().weak());
            panel_boxes(ui, self.settings);
        }
    }
    fn scroll_bars(&self, _: &Pane) -> [bool; 2] { [false, false] }   // the views scroll themselves
}

/// A box for every panel. True when one changed.
fn panel_boxes(ui: &mut egui::Ui, s: &mut crate::settings::Settings) -> bool {
    let mut ch = ui.checkbox(&mut s.show_left, "Functions").changed();
    for t in SideTab::ALL {
        let mut on = s.side_shown(t);
        if ui.checkbox(&mut on, t.title()).on_hover_text(t.about()).changed() { s.set_side(t, on); ch = true; }
    }
    ch |= ui.checkbox(&mut s.show_refs, "References").on_hover_text("The xrefs you asked for, one list for each").changed();
    ch | ui.checkbox(&mut s.show_bottom, "Console").changed()
}

pub fn add_to_menu(core: &mut Core) {
    let (text, bad) = match crate::appicon::add_to_menu() { Ok(()) => ("ReverseMe is in the app menu. The taskbar icon shows from the next start.".to_string(), false), Err(e) => (format!("Not added to the app menu: {e}"), true) };
    core.toasts.push(crate::app::core::Toast { text, at: std::time::Instant::now(), bad });
}

fn pane_title(l: &crate::app::core::Loaded, t: Pane) -> String {
    match t {
        Pane::Functions => "Functions".into(),
        Pane::Side(t) => t.title().into(),
        Pane::Context => String::new(),
        Pane::Console => "Console".into(),
        Pane::Refs => "References".into(),
        Pane::HexEd => "Hex editor".into(),
        Pane::Documents => String::new(),
        Pane::Doc(k) => match k {
            TabKind::Overview => "Start".to_string(),
            TabKind::Function(r) => l.md.name_of(r),
            TabKind::CallGraph(r) => format!("calls: {}", l.md.name_of(r)),
            TabKind::Table(id) => id.title().to_string(),
            TabKind::Hex => if l.extra.hex.view == crate::app::extra::DataView::Hex { "Hex".into() } else { "Listing".into() },
            TabKind::Sql => "SQL".into(),
            TabKind::Sdk => "Libraries".into(),
            TabKind::Triage => "Triage".into(),
            TabKind::Ai => "AI".into(),
            TabKind::Bookmarks => "Bookmarks".into(),
            TabKind::Search => "Search".into(),
            TabKind::Help => "Help".into(),
            TabKind::Recompile => "Recompile".into(),
            TabKind::Probe(r) => format!("probe: {}", l.md.name_of(r)),
            TabKind::ProbeBatch => "probe: batch".into(),
        },
    }
}

/// What shows between the panels: a little darker than they are.
fn gap_color(p: &super::theme::Pal) -> egui::Color32 {
    if p.gap < 2.0 { return p.border; }
    let k = if p.dark { 0.62 } else { 0.93 };
    let f = |x: u8| (x as f32 * k).round() as u8;
    egui::Color32::from_rgb(f(p.bg.r()), f(p.bg.g()), f(p.bg.b()))
}

fn dock_style(ctx: &Context, p: &super::theme::Pal) -> egui_dock::Style {
    let mut s = egui_dock::Style::from_egui(&ctx.style());
    s.tab_bar.bg_fill = p.panel;
    s.tab_bar.hline_color = p.border;
    s.tab_bar.height = (ctx.style().text_styles[&egui::TextStyle::Body].size + 14.0).round();
    // side by side without a gap, panels are square: they share a line
    let round = if p.gap < 2.0 { 0 } else { p.r8(8) };
    let top = egui::CornerRadius { nw: round, ne: round, sw: 0, se: 0 };
    s.tab_bar.corner_radius = top;
    s.dock_area_padding = Some(egui::Margin::same(if p.gap < 2.0 { 0 } else { p.gap as i8 }));
    let t = &mut s.tab;
    for (x, bg, fg) in [(&mut t.active, p.surface, p.text), (&mut t.inactive, p.panel, p.muted), (&mut t.focused, p.surface, p.accent), (&mut t.hovered, p.hover_bg, p.text),
                        (&mut t.active_with_kb_focus, p.surface, p.text), (&mut t.inactive_with_kb_focus, p.panel, p.text), (&mut t.focused_with_kb_focus, p.surface, p.accent)] {
        x.bg_fill = bg; x.text_color = fg; x.outline_color = p.border; x.corner_radius = top;
    }
    t.tab_body.bg_fill = p.bg;
    t.tab_body.stroke = egui::Stroke::NONE;
    t.tab_body.corner_radius = egui::CornerRadius { nw: 0, ne: 0, sw: round, se: round };
    t.tab_body.inner_margin = egui::Margin::same(6);
    s.separator.width = p.gap;
    s.separator.extra_interact_width = (8.0 - p.gap).max(2.0);
    s.separator.color_idle = gap_color(p);
    s.separator.color_hovered = p.border_strong;
    s.separator.color_dragged = p.accent;
    s.overlay.hovered_leaf_highlight.corner_radius = p.r(8);
    s.overlay.selection_color = p.accent.gamma_multiply(0.35);
    s
}

fn main_panes(ctx: &Context, core: &mut Core, mem: &mut UiMem, acts: &mut Vec<Action>) {
    // asked for in focus mode: the answer has to be seen
    if core.loaded().is_some_and(|l| l.extra.refs.raise) { mem.workspace.focus = false; }
    let docks = super::workspace::bar(ctx, core, mem, acts);
    let panels = super::dock::shown(docks.left, |t| docks.right && core.settings.side_shown(t), core.settings.show_bottom && !mem.workspace.focus, core.settings.show_refs && !mem.workspace.focus, core.hexed.show);
    let server_log = core.jobs.be.as_ref().map(|b| b.server_log()).unwrap_or_default();
    let tools = core.jobs.be.as_ref().and_then(|b| crate::app::recomp_run::find_tools(&b.env.exe));
    let open: Vec<String> = core.open_modules().into_iter().map(|m| m.0).collect();
    let mut focus_filter = std::mem::take(&mut core.dialogs.focus_filter);
    let Screen::Main(l) = &mut core.screen else { return };
    if let Some(panel) = mem.workspace.floating {
        let mut open = true;
        let title = if panel == Panel::Functions { "Functions" } else { "Function context" };
        let anchor = if panel == Panel::Functions { egui::Align2::LEFT_TOP } else { egui::Align2::RIGHT_TOP };
        let available = ctx.available_rect();
        egui::Window::new(title).id(egui::Id::new(("floating",title))).open(&mut open)
            .anchor(anchor, [0., available.top()]).collapsible(false)
            .fixed_size([(available.width()-44.).min(390.).max(220.), (available.height()-84.).max(120.)]).show(ctx, |ui| {
                ui.push_id(("floating", l.md.name.clone()), |ui| match panel {
                    Panel::Functions => funclist::show(ui, l, &mut core.settings.hide_library, &mut focus_filter, acts),
                    Panel::Context => side::show(ui, l, mem.side_tab.get_or_insert(SideTab::Info), &mut mem.comment_buf, acts),
                });
            });
        if !open { mem.workspace.floating = None; }
    }

    if !mem.docks.loaded { mem.docks.loaded = true; mem.docks.saved = super::dock::load(&core.settings.layout); }
    if core.settings.layout.is_empty() && mem.docks.saved.is_some() { mem.docks.reset(); }
    mem.docks.keep_only(&open);
    let name = l.md.name.clone();
    let area = ctx.available_rect();
    let share = |v: f32, whole: f32| (v / whole.max(1.0)).clamp(0.1, 0.45);
    let shares = super::dock::Shares { left: share(core.settings.left_width + 12.0, area.width()), right: share(core.settings.right_width, area.width()), bottom: share(core.settings.bottom_height, area.height()) };
    let dock = mem.docks.of(&name);
    dock.sync(&l.tabs, l.tabs.get(l.active).copied(), panels, shares);
    if let Some((new, old)) = l.beside.take() { dock.place_beside(new, old); }
    if std::mem::take(&mut mem.front_doc) { if let Some(t) = l.tabs.get(l.active) { dock.front(Pane::Doc(*t)); } }
    if let Some(t) = mem.raise_side.take() { dock.bring(Pane::Side(t)); }
    if std::mem::take(&mut core.hexed.raise) { dock.front(Pane::HexEd); }
    if std::mem::take(&mut l.extra.refs.raise) { dock.bring(Pane::Refs); }
    if focus_filter { dock.front(Pane::Functions); }
    core.hexed.focused = core.hexed.show && dock.focused() == Some(Pane::HexEd);
    core.dialogs.list_focused = dock.focused() == Some(Pane::Functions);
    if core.hexed.show && core.hexed.structs {   // the module's types can be laid over the bytes
        let t = l.tables.get(&TableId::Types);
        core.hexed.catalog = t.and_then(|t| t.data.ready()).and_then(|t| t.types.clone());
        if t.is_none_or(|t| t.data.is_empty()) { acts.push(Action::LoadTable(TableId::Types)); }
    }
    let held = egui::Id::new("dock-arrangement-at-press");
    let (pressed, released) = ctx.input(|i| (i.pointer.any_pressed(), i.pointer.any_released()));
    if pressed { let a = dock.arrangement(); ctx.data_mut(|d| d.insert_temp(held, a)); }
    let before = (core.settings.hide_library, core.settings.show_left, core.settings.show_right, core.settings.show_bottom, core.settings.side_off.clone());

    let p = pal(ctx);
    let mut v = Viewer { l, hexed: &mut core.hexed, settings: &mut core.settings, comment_buf: &mut mem.comment_buf, console_server: &mut mem.console_server, log: &mut core.log, server_log, tools: tools.as_deref(), focus_filter, acts, moves: vec![] };
    egui::CentralPanel::default().frame(egui::Frame::new().fill(gap_color(&p))).show(ctx, |ui| {
        let style = dock_style(ctx, &p);
        dock.wheel(ctx, style.tab_bar.height);
        egui_dock::DockArea::new(&mut dock.state).id(egui::Id::new(("dock", &name))).style(style)
            .show_leaf_close_all_buttons(false).show_leaf_collapse_buttons(false).show_secondary_button_hint(false).secondary_button_on_modifier(false).secondary_button_context_menu(false)
            .window_bounds(area).show_inside(ui, &mut v);
        if p.gap >= 2.0 { for n in dock.state.main_surface().iter() {
            if let egui_dock::Node::Leaf { rect, .. } = n { ui.painter().rect_stroke(*rect, p.r(8), egui::Stroke::new(1.0, p.border), egui::StrokeKind::Inside); }
        } }
    });
    let moves = std::mem::take(&mut v.moves);
    let moved = !moves.is_empty();
    for (t, m) in moves {
        match m {
            Move::Split(s) => dock.put(t, t, Some(s)),
            Move::Window => dock.float(t, egui::Rect::from_center_size(area.center(), area.size() * 0.5)),
        }
    }
    if let Some(t) = dock.picked() {
        if let Some(i) = l.tabs.iter().position(|x| *x == t) { l.active = i; if let TabKind::Function(r) = t { l.current = Some(r); } }
    }
    l.in_view = dock.in_view();
    // moved or resized by hand: from now on this is the layout, for new modules and the next start too
    let by_hand = moved || (released && ctx.data(|d| d.get_temp::<String>(held)).is_some_and(|a| a != dock.arrangement()));
    if by_hand {
        if let Some(s) = super::dock::to_save(&dock.state) {
            if let Ok(j) = serde_json::to_string(&s) { core.settings.layout = j; core.settings_dirty = true; mem.docks.saved = Some(s); }
        }
    }
    if before != (core.settings.hide_library, core.settings.show_left, core.settings.show_right, core.settings.show_bottom, core.settings.side_off.clone()) { core.settings_dirty = true; }
}

fn console(ui: &mut egui::Ui, server: &mut bool, log: &mut Vec<String>, server_log: &[String]) {
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        ui.checkbox(server, "Server log").on_hover_text("Show the raw ReverseMe server trace instead of activity");
        if ui.small_button("Clear").clicked() { log.clear(); }
    });
    egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
        if *server {
            for line in server_log.iter().rev().take(300).rev() { ui.label(RichText::new(line).monospace().size(11.0).color(p.muted)); }
        } else if log.is_empty() {
            ui.label(RichText::new("Results and activity show here \u{2014} opened files, imports, errors.").color(p.muted));
        } else {
            for line in log.iter().rev().take(500).rev() {
                let err = line.starts_with("ERROR");
                ui.label(RichText::new(line).monospace().size(11.5).color(if err { p.bad } else { p.text }));
            }
        }
    });
}

fn document(ui: &mut egui::Ui, l: &mut crate::app::core::Loaded, t: TabKind, settings: &mut crate::settings::Settings, tools: Option<&std::path::Path>, acts: &mut Vec<Action>) {
    match t {
        TabKind::Overview => overview::show(ui, l, acts),
        TabKind::Function(r) => {
            // recompile results of this module (its grading row in the header): read once, on first need
            if l.extra.recomp.data.is_empty() && settings.recompile.iter().any(|s| s.module == l.md.name) {
                acts.push(Action::Recomp(crate::app::recomp::RecompAct::Reload));
            }
            let bm = settings.bookmarks.iter().any(|b| b.module == l.md.name && b.rva == r);
            fnview::show(ui, l, r, bm, l.extra.show_minimap || true, acts)
        }
        TabKind::CallGraph(r) => callgraph::show(ui, l, r, acts),
        TabKind::Table(TableId::Classes) => super::classes::show(ui, l, acts),
        TabKind::Table(id) => {
            let base = l.md.image_base;
            let md = l.md.clone();
            let ts = l.tables.entry(id).or_default();
            tables::show(ui, id, ts, base, &md, acts)
        }
        TabKind::Hex => { let md = l.md.clone(); hex::show(ui, &mut l.extra.hex, &md, acts) }
        TabKind::Sql => { let b = l.md.image_base; sql::show(ui, &mut l.extra.sql, settings, b, acts) }
        TabKind::Sdk => libs::show(ui, l, if settings.store_mode == crate::settings::StoreMode::Scratch { "scratch copy" } else { "project" }, acts),
        TabKind::Triage => super::triage::show(ui, l, acts),
        TabKind::Ai => super::ai::show(ui, l, acts),
        TabKind::Bookmarks => bookmarks::show(ui, settings, &l.md.name, acts),
        TabKind::Search => { let md = l.md.clone(); super::search::show(ui, &mut l.extra.search, &md, acts) }
        TabKind::Help => {}
        TabKind::Recompile => {
            let has = settings.recompile.iter().any(|s| s.module == l.md.name);
            super::recomp::show(ui, l, has, &mut settings.recompile_build, tools, acts)
        }
        TabKind::Probe(r) => super::probe::show(ui, l, r, acts),
        TabKind::ProbeBatch => super::probe::show_batch(ui, l, acts),
    }
}
