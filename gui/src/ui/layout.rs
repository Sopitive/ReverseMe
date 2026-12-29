//! The main window: menu, toolbar, panes, status/hint bar, dialogs.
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
    pub side_tab: Option<SideTab>,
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
    else if core.crash_watch.active.is_none() { shortcuts::handle(ctx, core, &mut acts); }
    if core.dialogs.outline.is_none() && !core.show_diff && matches!(core.screen, Screen::Main(_)) && core.dialogs.reader.is_none() && core.dialogs.palette.is_none()
        && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F11)) {
        mem.workspace.focus = !mem.workspace.focus;
        mem.workspace.floating = None;
    }
    menu(ctx, core, mem, &mut acts);
    status(ctx, core, &mut acts);
    if core.show_diff && core.diff.is_none() { core.show_diff = false; }
    core.poll_crashes(ctx);
    super::crash_report::tabs(ctx, &mut core.crash_watch);
    match &core.screen {
        _ if core.crash_watch.active.is_some() => super::crash_report::show(ctx, &core.crash_watch),
        Screen::Main(_) if core.show_diff => diff_pane(ctx, core, &mut acts),
        Screen::Main(_) => main_panes(ctx, core, mem, &mut acts),
        _ => {
            egui::CentralPanel::default().show(ctx, |ui| welcome::show(ui, core, &mut acts));
        }
    }
    super::classes::dialogs(ctx, core, &mut acts);
    dialogs::goto(ctx, core, &mut acts);
    dialogs::rename(ctx, core, &mut acts);
    dialogs::rename_local(ctx, core, &mut acts);
    dialogs::set_type(ctx, core, &mut acts);
    dialogs::xrefs(ctx, core, &mut acts);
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
    settings_win::locate(ctx, core, &mut acts);
    palette::show(ctx, core, &mut acts);
    palette::reader(ctx, core);
    if core.dialogs.help {
        helpwin::show(ctx, core, &mut acts);
    }
    toasts(ctx, core);
    super::languages::show(ctx, core);
    // ShowCallers wants the right panel on Calls; that is UI-only state (this frame's `mem`),
    // not part of Core, so it is handled here rather than in Core::apply.
    if acts.iter().any(|a| matches!(a, Action::ShowCallers(_))) {
        mem.side_tab = Some(SideTab::Calls);
        mem.workspace.reveal(Panel::Context);
        core.settings.show_right = true; // the panel being asked for must actually be visible
    }
    if acts.iter().any(|a| matches!(a, Action::Goto(_) | Action::GotoAddr(_) | Action::OpenTab(_))) {
        mem.workspace.floating = None;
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
                if ui.add_enabled(have_module, egui::Button::new("Import symbols (IDA / Ghidra / PDB / map)...")).on_hover_text("Bring names, types, prototypes and comments from an IDA / Ghidra database, a PDB, or a linker map into the open module").clicked() { acts.push(Action::ShowImport); ui.close_menu(); }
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
                for (panel, title, visible) in [(Panel::Functions, "Function list", &mut core.settings.show_left),
                                                (Panel::Context, "Context panel", &mut core.settings.show_right)] {
                    if ui.checkbox(visible, title).changed() {
                        if *visible { mem.workspace.reveal(panel); }
                        else if mem.workspace.floating == Some(panel) { mem.workspace.floating = None; }
                        core.settings_dirty = true;
                    }
                }
                if ui.checkbox(&mut core.settings.show_bottom, "Console").changed() {
                    mem.workspace.focus = false;
                    core.settings_dirty = true;
                }
                ui.checkbox(&mut mem.workspace.focus, "Focus mode   F11");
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
    ui.painter().rect(r, egui::CornerRadius::same(6), fill, egui::Stroke::new(if resp.has_focus() {2.0_f32} else {1.0_f32}, if resp.has_focus() { p.accent } else if resp.hovered() { p.border_strong } else { p.border }), egui::StrokeKind::Inside);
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
            let store_tip = format!("Store: {}\n{}\nCtrl+R reloads from it.  Change the store in Settings.", core.store_path(), core.store_sync_hint());
            let real = core.store_label() == "project";
            super::widgets::badge(ui, if real { "Edits save to the project" } else { "Edits save to a scratch copy" }, if real { p.lib } else { p.good }).on_hover_text(store_tip);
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

fn main_panes(ctx: &Context, core: &mut Core, mem: &mut UiMem, acts: &mut Vec<Action>) {
    let docks = super::workspace::bar(ctx, core, mem, acts);
    let (sl, sr, sb) = (docks.left, docks.right, core.settings.show_bottom && !mem.workspace.focus);
    let mut hide_lib = core.settings.hide_library;
    let mut focus = std::mem::take(&mut core.dialogs.focus_filter);
    let (lw, rw, bh) = (core.settings.left_width, core.settings.right_width, core.settings.bottom_height);
    let log = core.jobs.be.as_ref().map(|b| b.server_log()).unwrap_or_default();
    let tools = core.jobs.be.as_ref().and_then(|b| crate::app::recomp_run::find_tools(&b.env.exe));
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
                    Panel::Functions => funclist::show(ui, l, &mut hide_lib, &mut focus, acts),
                    Panel::Context => side::show(ui, l, mem.side_tab.get_or_insert(SideTab::Info), &mut mem.comment_buf, acts),
                });
            });
        if !open { mem.workspace.floating = None; }
    }
    if sl {
        let r = egui::SidePanel::left("funcs").default_width(lw).width_range(245.0..=docks.max_left.min(700.)).show(ctx, |ui| {
            // every scroll position / widget id below is per module, so switching modules keeps each one's place
            let key = l.md.name.clone();
            ui.push_id(("module", key), |ui| funclist::show(ui, l, &mut hide_lib, &mut focus, acts)).inner
        });
        if lw <= docks.max_left && lw != r.response.rect.width() {
            core.settings.left_width = r.response.rect.width();
            core.settings_dirty = true;
        }
    }
    let Screen::Main(l) = &mut core.screen else { return };
    if sr {
        let r = egui::SidePanel::right("ctx").default_width(rw).width_range(255.0..=docks.max_right.min(700.)).show(ctx, |ui| {
            let mut t = mem.side_tab.unwrap_or(SideTab::Info);
            let key = l.md.name.clone();
            ui.push_id(("module", key), |ui| side::show(ui, l, &mut t, &mut mem.comment_buf, acts));
            mem.side_tab = Some(t);
        });
        if rw <= docks.max_right && rw != r.response.rect.width() {
            core.settings.right_width = r.response.rect.width();
            core.settings_dirty = true;
        }
    }
    if sb {
        let mut clear = false;
        egui::TopBottomPanel::bottom("console").default_height(bh).resizable(true).show(ctx, |ui| {
            let p = pal(ui.ctx());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Console").strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Clear").clicked() { clear = true; }
                    ui.checkbox(&mut mem.console_server, "Server log").on_hover_text("Show the raw ReverseMe server trace instead of activity");
                });
            });
            egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                if mem.console_server {
                    for line in log.iter().rev().take(300).rev() { ui.label(RichText::new(line).monospace().size(11.0).color(p.muted)); }
                } else if core.log.is_empty() {
                    ui.label(RichText::new("Results and activity show here \u{2014} opened files, imports, errors.").color(p.muted));
                } else {
                    for line in core.log.iter().rev().take(500).rev() {
                        let err = line.starts_with("ERROR");
                        ui.label(RichText::new(line).monospace().size(11.5).color(if err { p.bad } else { p.text }));
                    }
                }
            });
        });
        if clear { core.log.clear(); }
    }
    core.settings.hide_library = hide_lib;
    let Screen::Main(l) = &mut core.screen else { return };
    egui::CentralPanel::default().show(ctx, |ui| { let key = l.md.name.clone(); ui.push_id(("module", key), |ui| centre(ui, l, &mut core.settings, tools.as_deref(), acts)); });
}

fn centre(ui: &mut egui::Ui, l: &mut crate::app::core::Loaded, settings: &mut crate::settings::Settings, tools: Option<&std::path::Path>, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let tab_key = ui.id().with("last-active-document");
    let changed = ui.data_mut(|d| {
        let old = d.get_temp::<usize>(tab_key);
        d.insert_temp(tab_key, l.active);
        old != Some(l.active)
    });
    egui::ScrollArea::horizontal().id_salt("documents").auto_shrink([false,true]).show(ui, |ui| {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        let tabs = l.tabs.clone();
        for (i, t) in tabs.iter().enumerate() {
            let title = match t {
                TabKind::Overview => "Start".to_string(),
                TabKind::Function(r) => l.md.name_of(*r),
                TabKind::CallGraph(r) => format!("calls: {}", l.md.name_of(*r)),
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
                TabKind::Probe(r) => format!("probe: {}", l.md.name_of(*r)),
                TabKind::ProbeBatch => "probe: batch".into(),
            };
            let short: String = if title.chars().count() > 26 { title.chars().take(25).collect::<String>() + "\u{2026}" } else { title.clone() };
            let r = super::widgets::tab(ui, l.active == i, &short, tabs.len() > 1, &title);
            if changed && l.active == i { ui.scroll_to_rect(r.rect, None); }
            if r.clicked { l.active = i; if let TabKind::Function(r) = t { l.current = Some(*r); } }
            if r.close { acts.push(Action::CloseTab(i)); }
        }
    });
    });
    let y = ui.cursor().top();
    ui.painter().hline(ui.max_rect().x_range(), y - ui.spacing().item_spacing.y + 0.5, egui::Stroke::new(1.0, p.border));
    ui.add_space(4.0);
    let Some(t) = l.tabs.get(l.active).copied() else { return };
    // a view wider than its pane is cut at the pane's edge: the side panels are drawn first and would be painted over
    let area = ui.available_rect_before_wrap();
    ui.allocate_new_ui(egui::UiBuilder::new().max_rect(area), |ui| {
        ui.set_clip_rect(ui.clip_rect().intersect(area.expand2(egui::vec2(6.0, 8.0))));
        document(ui, l, t, settings, tools, acts);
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
