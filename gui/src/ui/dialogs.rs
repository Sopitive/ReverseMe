//! Small modal-ish windows: go to, rename, comment, error details, about.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::Core;
use egui::{Context, Key, RichText};

fn enter(ui: &egui::Ui) -> bool {
    ui.input(|i| i.key_pressed(Key::Enter))
}
pub fn esc(ctx: &Context) -> bool {
    ctx.input(|i| i.key_pressed(Key::Escape))
}

pub fn goto(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some(mut text) = core.dialogs.goto.take() else { return };
    let mut keep = true;
    egui::Window::new("Go to").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_TOP, [0.0, 90.0]).show(ctx, |ui| {
        ui.label("An address (0x1A30), or part of a function name:");
        let r = ui.add(egui::TextEdit::singleline(&mut text).desired_width(340.0));
        r.request_focus();
        if enter(ui) {
            if let Some(l) = core.loaded() {
                let t = text.trim();
                if let Some(v) = crate::util::parse_num(t) {
                    let rva = if v >= l.md.image_base { v - l.md.image_base } else { v };
                    acts.push(Action::GotoAddr(rva));
                } else if let Some(&r) = l.names.get(t) {
                    acts.push(Action::Goto(r));
                } else if let Some(f) = l.md.funcs.iter().find(|f| f.name.to_lowercase().contains(&t.to_lowercase())) {
                    acts.push(Action::Goto(f.rva));
                } else {
                    core.toast(format!("Nothing called '{}'", t));
                }
            }
            keep = false;
        }
    });
    if esc(ctx) {
        keep = false;
    }
    if keep {
        core.dialogs.goto = Some(text);
    }
}

pub fn rename(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some((rva, mut text)) = core.dialogs.rename.take() else { return };
    let mut keep = true;
    let store = core.store_label();
    egui::Window::new("Rename").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_TOP, [0.0, 90.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.label("New name for this function:");
        let r = ui.add(egui::TextEdit::singleline(&mut text).desired_width(340.0).font(egui::TextStyle::Monospace));
        if !r.has_focus() {
            r.request_focus();
        }
        let ok = crate::app::edit::valid_name(&text);
        if !ok && !text.is_empty() {
            ui.colored_label(p.bad, "Use letters, digits and _ (not starting with a digit).");
        }
        ui.label(RichText::new(format!("Saved to the {} - see Settings to change where names go. Ctrl+Z undoes.", store)).color(p.muted));
        ui.horizontal(|ui| {
            if (ui.add_enabled(ok, super::widgets::primary(ui.ctx(), "Rename")).clicked() || (enter(ui) && ok)) && ok {
                acts.push(Action::Rename(rva, text.clone()));
                keep = false;
            }
            if ui.button("Cancel").clicked() {
                keep = false;
            }
        });
    });
    if esc(ctx) {
        keep = false;
    }
    if keep {
        core.dialogs.rename = Some((rva, text));
    }
}

pub fn rename_local(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some((fr, orig, mut text)) = core.dialogs.rename_local.take() else { return };
    let mut keep = true;
    let store = core.store_label();
    egui::Window::new("Rename variable").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_TOP, [0.0, 90.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.label(format!("New name for '{}':", orig));
        let r = ui.add(egui::TextEdit::singleline(&mut text).desired_width(340.0).font(egui::TextStyle::Monospace));
        if !r.has_focus() {
            r.request_focus();
        }
        let ok = crate::app::edit::valid_name(&text);
        if !ok && !text.is_empty() {
            ui.colored_label(p.bad, "Use letters, digits and _ (not starting with a digit).");
        }
        ui.label(RichText::new(format!("Renames this local/argument in the function. Saved to the {}.", store)).color(p.muted));
        ui.horizontal(|ui| {
            if (ui.add_enabled(ok, super::widgets::primary(ui.ctx(), "Rename")).clicked() || (enter(ui) && ok)) && ok {
                acts.push(Action::RenameLocal(fr, orig.clone(), text.clone()));
                keep = false;
            }
            if ui.button("Cancel").clicked() {
                keep = false;
            }
        });
    });
    if esc(ctx) {
        keep = false;
    }
    if keep {
        core.dialogs.rename_local = Some((fr, orig, text));
    }
}

/// Xrefs to (IDA X): every reference as a filterable list; Enter / double-click jumps, Esc closes.
pub fn xrefs(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    use crate::model::xrefs::{place, XrefQuery};
    let Some(mut d) = core.dialogs.xrefs.take() else { return };
    let md = core.loaded().map(|l| l.md.clone());
    let va = |a: u64| md.as_ref().map(|m| m.va(a)).unwrap_or_else(|| crate::util::hex(a));
    let mut keep = true;
    let mut jump: Option<crate::model::xrefs::XrefRow> = None;
    let title = format!("Xrefs to {}", d.query.title());
    egui::Window::new(title).id(egui::Id::new("xrefs-win")).collapsible(false).resizable(true).default_size([760.0, 420.0])
        .anchor(egui::Align2::CENTER_TOP, [0.0, 70.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.horizontal(|ui| {   // above the list: a list that fills the window would push a footer out of it
            if ui.button("Close").clicked() { keep = false; }
            ui.label(RichText::new("Click a place to go there. Up/Down select, Enter jumps, Esc closes").color(p.muted));
        });
        let r = ui.add(egui::TextEdit::singleline(&mut d.filter).desired_width(f32::INFINITY).hint_text("filter: type, function, instruction"));
        if !r.has_focus() { r.request_focus(); }
        match &d.rows {
            crate::app::slot::Slot::Loading { .. } | crate::app::slot::Slot::Empty => { ui.spinner(); }
            crate::app::slot::Slot::Failed(e) => { ui.colored_label(p.bad, e.report()); }
            crate::app::slot::Slot::Ready(rows) => {
                let f = d.filter.to_lowercase();
                let shown: Vec<&crate::model::xrefs::XrefRow> = rows.iter()
                    .filter(|x| f.is_empty() || x.kind.to_lowercase().contains(&f) || x.func.to_lowercase().contains(&f) || x.text.to_lowercase().contains(&f))
                    .collect();
                ui.label(RichText::new(match (&d.query, rows.len()) {
                    (_, 0) => "No references found. A function reached only through a pointer computed at run time, or data read through a register, has none here: try Calls > callers, or `reach`.".to_string(),
                    (XrefQuery::Local(..), n) => format!("{} line(s) of this function use it", n),
                    (_, n) => format!("{} reference(s){}", n, if shown.len() != n { format!(", {} shown", shown.len()) } else { String::new() }),
                }).color(p.muted));
                if ui.input(|i| i.key_pressed(egui::Key::ArrowDown)) { d.sel = (d.sel + 1).min(shown.len().saturating_sub(1)); }
                if ui.input(|i| i.key_pressed(egui::Key::ArrowUp)) { d.sel = d.sel.saturating_sub(1); }
                d.sel = d.sel.min(shown.len().saturating_sub(1));
                if enter(ui) { jump = shown.get(d.sel).map(|x| (*x).clone()); }
                egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 18.0, shown.len(), |ui, range| {
                    egui::Grid::new("xref-rows").num_columns(3).striped(true).min_col_width(60.0).show(ui, |ui| {
                        for i in range {
                            let x = shown[i];
                            let loc = match x.line { Some(l) => format!("line {}", l + 1), None => place(x, &va) };
                            let sel = i == d.sel;
                            let a = ui.selectable_label(sel, RichText::new(&x.kind).monospace());
                            let b = ui.selectable_label(sel, RichText::new(loc).monospace().color(ui.visuals().hyperlink_color)).on_hover_cursor(egui::CursorIcon::PointingHand);
                            if b.clicked() { jump = Some(x.clone()); }
                            let c = ui.selectable_label(sel, RichText::new(&x.text).monospace());
                            for resp in [a, b, c] {
                                if resp.clicked() { d.sel = i; }
                                if resp.double_clicked() { jump = Some(x.clone()); }
                            }
                            ui.end_row();
                        }
                    });
                });
            }
        }
    });
    if let Some(x) = jump {
        match (&d.query, x.line) {
            (XrefQuery::Local(f, _), Some(line)) => {
                if let Some(st) = core.loaded().and_then(|l| l.fns.get_mut(f)) {
                    st.scroll_to_line = Some(line);
                    st.code_sel.clear();
                    st.code_sel.active = true;
                    st.code_sel.head = crate::model::textsel::Pos { line, col: 0 };
                    st.code_sel.anchor = st.code_sel.head;
                }
            }
            _ => acts.push(Action::GotoAddr(x.at)),
        }
        keep = false;
    }
    if esc(ctx) { keep = false; }
    if keep { core.dialogs.xrefs = Some(d); }
}

/// Set type (Y): a C type for a local / argument / return / global, written with `types set-*`.
pub fn set_type(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some((t, mut text)) = core.dialogs.set_type.take() else { return };
    let mut keep = true;
    let store = core.store_label();
    egui::Window::new("Set type").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_TOP, [0.0, 90.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.label(format!("C type of {}:", t.describe()));
        let r = ui.add(egui::TextEdit::singleline(&mut text).desired_width(380.0).font(egui::TextStyle::Monospace).hint_text("e.g. float *, unsigned int, struct s_player *"));
        if !r.has_focus() {
            r.request_focus();
        }
        if !t.current.is_empty() {
            ui.label(RichText::new(format!("Now: {}", t.current)).color(p.muted).monospace());
        }
        ui.label(RichText::new(format!(
            "Scalars and pointers work as is; a struct must be imported first (Types tab, or `types import file.h`). \
             Empty clears your type. The function is decompiled again; Ctrl+Z undoes. Saved to the {}.", store)).color(p.muted));
        ui.horizontal(|ui| {
            let label = if text.trim().is_empty() { "Clear type" } else { "Set type" };
            if ui.add(super::widgets::primary(ui.ctx(), label)).clicked() || enter(ui) {
                acts.push(Action::SetType(t.clone(), text.clone()));
                keep = false;
            }
            if ui.button("Cancel").clicked() {
                keep = false;
            }
        });
    });
    if esc(ctx) {
        keep = false;
    }
    if keep {
        core.dialogs.set_type = Some((t, text));
    }
}

pub fn comment(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some((rva, mut text)) = core.dialogs.comment.take() else { return };
    let mut keep = true;
    egui::Window::new("Comment").collapsible(false).anchor(egui::Align2::CENTER_TOP, [0.0, 90.0]).show(ctx, |ui| {
        ui.label("What does this function do? (Ctrl+Enter saves)");
        let r = ui.add(egui::TextEdit::multiline(&mut text).desired_rows(4).desired_width(400.0));
        if !r.has_focus() {
            r.request_focus();
        }
        let save = ui.input(|i| i.modifiers.command && i.key_pressed(Key::Enter));
        ui.horizontal(|ui| {
            if ui.add(super::widgets::primary(ui.ctx(), "Save")).clicked() || save {
                acts.push(Action::Comment(rva, text.clone()));
                keep = false;
            }
            if ui.button("Cancel").clicked() {
                keep = false;
            }
        });
    });
    if esc(ctx) {
        keep = false;
    }
    if keep {
        core.dialogs.comment = Some((rva, text));
    }
}

/// `;` on an instruction / C line: the comment at that address (an empty text removes it). Enter saves, Shift+Enter
/// makes a new line.
pub fn addr_comment(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some(mut d) = core.dialogs.addr_comment.take() else { return };
    let mut keep = true;
    let (va, imported) = core.loaded().map(|l| (l.md.image_base + d.rva, l.md.comments.get(&d.rva).map(|c| c.imported.clone()).unwrap_or_default())).unwrap_or_default();
    egui::Window::new("Comment").collapsible(false).anchor(egui::Align2::CENTER_TOP, [0.0, 90.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.label(RichText::new(format!("At {} (Enter saves, Shift+Enter: new line; empty removes it)", crate::util::hex(va))).color(p.muted));
        if !imported.is_empty() { ui.label(RichText::new(format!("Imported: {}", imported)).color(p.muted).size(11.5)); }
        let r = ui.add(egui::TextEdit::multiline(&mut d.text).desired_rows(2).desired_width(420.0));
        if !r.has_focus() { r.request_focus(); }
        let enter = ui.input(|i| i.key_pressed(Key::Enter) && !i.modifiers.shift);
        if enter && d.text.ends_with('\n') { d.text.pop(); }
        ui.horizontal(|ui| {
            if ui.add(super::widgets::primary(ui.ctx(), "Save")).clicked() || enter {
                acts.push(Action::AddrComment(d.rva, d.text.trim_end().to_string()));
                keep = false;
            }
            if !d.before.is_empty() && ui.button("Remove").clicked() {
                acts.push(Action::AddrComment(d.rva, String::new()));
                keep = false;
            }
            if ui.button("Cancel").clicked() { keep = false; }
        });
    });
    if esc(ctx) { keep = false; }
    if keep { core.dialogs.addr_comment = Some(d); }
}

pub fn import(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    use crate::app::core::ImportSource;
    let Some(mut d) = core.dialogs.import.take() else { return };
    let mut keep = true;
    let module = core.loaded().map(|l| l.md.name.clone()).unwrap_or_default();
    egui::Window::new("Import symbols").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_TOP, [0.0, 70.0]).default_width(520.0).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.label(RichText::new(format!("Bring names, types, prototypes and comments into {}", if module.is_empty() { "the open module" } else { &module })).color(p.muted));
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("From:");
            ui.radio_value(&mut d.source, ImportSource::Ida, "IDA database");
            ui.radio_value(&mut d.source, ImportSource::Ghidra, "Ghidra project");
            ui.radio_value(&mut d.source, ImportSource::Pdb, "PDB");
            ui.radio_value(&mut d.source, ImportSource::Map, "Link map");
            if ui.radio_value(&mut d.source, ImportSource::Unity, "Unity").clicked() && d.path.trim().is_empty() {
                if let Some(m) = core.loaded().and_then(|l| l.unity()) { d.path = m.to_string_lossy().into_owned(); }
            }
        });
        let (label, hint, filters): (&str, &str, &[(&str, &[&str])]) = match d.source {
            ImportSource::Ida => ("Database:", "mylib.dll.i64 / .idb", &[("IDA database", &["i64", "idb"]), ("All files", &["*"])]),
            ImportSource::Ghidra => ("Project:", "project.gpr or project folder", &[("Ghidra project", &["gpr"]), ("All files", &["*"])]),
            ImportSource::Pdb => ("PDB:", "mylib.pdb", &[("PDB", &["pdb"]), ("All files", &["*"])]),
            ImportSource::Unity => ("Metadata:", "<Game>_Data/il2cpp_data/Metadata/global-metadata.dat", &[("Unity metadata", &["dat"]), ("All files", &["*"])]),
            ImportSource::Map => ("Link map:", "mymodule.map", &[("Link map", &["map"]), ("All files", &["*"])]),
        };
        ui.horizontal(|ui| {
            ui.label(label);
            ui.add(egui::TextEdit::singleline(&mut d.path).desired_width(300.0).hint_text(hint));
            if ui.button("Browse...").clicked() {
                let mut fd = rfd::FileDialog::new().set_title(hint);
                for (n, e) in filters { fd = fd.add_filter(*n, e); }
                let pick = fd.pick_file().or_else(|| if d.source == ImportSource::Ghidra { rfd::FileDialog::new().set_title("Ghidra project folder").pick_folder() } else { None });
                if let Some(path) = pick {
                    d.path = path.to_string_lossy().into_owned();
                }
            }
        });
        match d.source {
            ImportSource::Ghidra => { ui.horizontal(|ui| {
                ui.label("Program:");
                ui.add(egui::TextEdit::singleline(&mut d.program).desired_width(300.0).hint_text("program name inside the project, e.g. mylib.dll"));
            }); }
            ImportSource::Ida => { ui.checkbox(&mut d.idalib, "Use idalib instead of the built-in reader (not needed for most databases)")
                .on_hover_text("Off (recommended): read the .i64/.idb directly -- names, functions, comments, prototypes, globals, typedefs, enums and struct/union layouts. No IDA or Python needed.\nOn: run IDA's idalib exporter (requires IDA and the idapro Python package). Only adds the rare layouts the built-in reader leaves out (image-base-relative pointers, some bitfield packings) and bitmask enums."); }
            ImportSource::Pdb => { ui.label(RichText::new("Reads a native PDB (names, prototypes, struct/union/enum layouts) -- no DIA/llvm.").color(p.muted).size(11.5)); }
            ImportSource::Unity => { ui.label(RichText::new("The C# of a Unity game (IL2CPP): classes with fields, methods with prototypes, static fields and texts.").color(p.muted).size(11.5)); }
            ImportSource::Map => { ui.label(RichText::new("Reads a linker map (MSVC / Xbox 360) and applies its function & data symbol names.").color(p.muted).size(11.5)); }
        }
        ui.checkbox(&mut d.dry_run, if d.source == ImportSource::Map { "Preview only (list proposals, write nothing)" } else { "Dry run (preview counts, write nothing)" });
        ui.add_space(4.0);
        ui.label(RichText::new("The summary appears in the Console. A real import writes to the annotation store (Ctrl+Z does not undo it); preview first.").color(p.muted).size(11.5));
        ui.add_space(4.0);
        let ready = !d.path.trim().is_empty() && (d.source != ImportSource::Ghidra || !d.program.trim().is_empty()) && !module.is_empty();
        ui.horizontal(|ui| {
            if ui.add_enabled(ready, super::widgets::primary(ui.ctx(), if d.dry_run { "Preview" } else { "Import" })).clicked() {
                acts.push(Action::RunImport(d.source, d.path.trim().to_string(), d.program.trim().to_string(), d.dry_run, d.idalib));
                keep = false;
            }
            if ui.button("Cancel").clicked() {
                keep = false;
            }
        });
    });
    if esc(ctx) {
        keep = false;
    }
    if keep {
        core.dialogs.import = Some(d);
    }
}

pub fn error(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some(e) = core.dialogs.error.clone() else { return };
    let mut open = true;
    egui::Window::new("Something went wrong").open(&mut open).default_width(560.0).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.colored_label(p.bad, &e.message);
        ui.label(RichText::new("Command that failed:").color(p.muted));
        ui.label(RichText::new(&e.command).monospace());
        if !e.detail.is_empty() {
            egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                ui.label(RichText::new(&e.detail).monospace().size(11.5));
            });
        }
        ui.horizontal(|ui| {
            if ui.button("Copy details").clicked() {
                acts.push(Action::Copy(e.report()));
            }
            if ui.button("Close").clicked() {
                core.dialogs.error = None;
            }
        });
    });
    if !open {
        core.dialogs.error = None;
    }
}

pub fn about(ctx: &Context, core: &mut Core) {
    let mut open = core.dialogs.about;
    egui::Window::new("About ReverseMe GUI").open(&mut open).collapsible(false).show(ctx, |ui| {
        ui.label(RichText::new("ReverseMe GUI").heading());
        ui.label(format!("Version {}", env!("CARGO_PKG_VERSION")));
        ui.label(format!("Command line: {}", if core.cli_version.is_empty() { "not found".into() } else { core.cli_version.clone() }));
        ui.label("This window drives the ReverseMe command line; all analysis happens there.");
    });
    core.dialogs.about = open;
}

/// Compare > Compare two versions: choose the two builds (any files on disk), see the module name each opens
/// under, Run; then the progress of opening and matching them.
pub fn compare_setup(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    use crate::app::diff::DiffAct;
    use crate::model::versions::Plan;
    if core.dialogs.compare.is_none() {
        return;
    }
    core.refresh_compare_plan();
    let Some(mut d) = core.dialogs.compare.take() else { return };
    let mut keep = true;
    let open_paths: Vec<String> = core.open_modules().into_iter().filter_map(|(n, _)| core.module_data(&n).map(|m| if m.open_path.is_empty() { m.path.clone() } else { m.open_path.clone() })).collect();
    egui::Window::new("Compare two versions").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_TOP, [0.0, 70.0]).default_width(900.0).show(ctx, |ui| {
        let p = pal(ui.ctx());
        let running = d.run.is_some();
        ui.label(RichText::new("Two builds of a program or DLL (e.g. an older and a newer haloreach.dll). They need not be open: each is opened as a module, then builddiff matches their functions. An Xbox 360 .xex on either side is matched by xdiff instead (from the decompiler's IR, across architectures; the first run fingerprints both builds and can take 30+ minutes).").color(p.muted));
        ui.add_space(6.0);
        ui.vertical(|ui| {
            for (label, path, hint) in [("A (old)", &mut d.a, "the older build: its names port to B"), ("B (new)", &mut d.b, "the newer build")] {
                ui.horizontal(|ui| {
                    ui.add_sized([60.0, 18.0], egui::Label::new(RichText::new(label).strong()));
                    ui.add_enabled(!running, egui::TextEdit::singleline(path).desired_width(600.0).hint_text(hint));
                    if ui.add_enabled(!running, egui::Button::new("Browse...")).clicked() {
                        let mut fd = rfd::FileDialog::new().set_title(format!("{label}: choose a build")).add_filter("Programs and DLLs", &["dll", "exe", "sys", "efi"]).add_filter("All files", &["*"]);
                        if let Some(dir) = std::path::Path::new(path.as_str()).parent().filter(|d| d.is_dir()) { fd = fd.set_directory(dir); }
                        if let Some(f) = fd.pick_file() { *path = f.to_string_lossy().into_owned(); }
                    }
                    if !open_paths.is_empty() {
                        ui.add_enabled_ui(!running, |ui| {
                            ui.menu_button("Open module", |ui| {
                                for op in &open_paths {
                                    if ui.button(op).clicked() { *path = op.clone(); ui.close_menu(); }
                                }
                            });
                        });
                    }
                });
            }
        });
        if ui.add_enabled(!running, egui::Button::new("A <-> B")).on_hover_text("Swap: A is the older build").clicked() {
            std::mem::swap(&mut d.a, &mut d.b);
        }
        ui.add_space(4.0);
        let ok = matches!(d.plan, Some(Ok(_)));
        match &d.plan {
            Some(Ok((pa, pb))) => {
                for (s, pl) in [("A", pa), ("B", pb)] {
                    let t = match pl {
                        Plan::Reuse(n) => format!("{s} is open as {n}"),
                        Plan::Plain(n) => format!("{s} opens as {n}"),
                        Plan::Alias { name, link } => format!("{s} opens as {name}: its own name already means another file here, so it goes through a link ({}) and that name keeps its meaning", link.display()),
                    };
                    ui.label(RichText::new(t).color(p.muted).small());
                }
            }
            Some(Err(e)) => { ui.label(RichText::new(e).color(if d.a.is_empty() || d.b.is_empty() { p.muted } else { p.bad })); }
            None => {}
        }
        if !d.error.is_empty() { ui.colored_label(p.bad, &d.error); }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if let Some(r) = &d.run {
                ui.spinner();
                ui.label(format!("{}  ({}s)", r.stage, r.since.elapsed().as_secs()));
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
                if ui.button("Stop").on_hover_text("Stop after the file being opened (it stays open)").clicked() { acts.push(Action::Diff(DiffAct::CancelCompare)); }
            } else {
                if ui.add_enabled(ok, super::widgets::primary(ui.ctx(), "Run comparison")).on_disabled_hover_text("Choose two different files").clicked() || (ok && enter(ui)) {
                    acts.push(Action::Diff(DiffAct::StartCompare));
                }
                if ui.button("Cancel").clicked() || esc(ctx) { keep = false; }
            }
        });
    });
    if keep { core.dialogs.compare = Some(d); }
}

/// Patch an instruction: assemble (Intel syntax, `;` between instructions) or raw bytes. Enter applies; an error from
/// the CLI (unknown instruction, overlap, outside the file) stays in the dialog.
pub fn patch(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    use crate::app::patches::{PatchAct, PatchMode};
    let Some(mut d) = core.dialogs.patch.take() else { return };
    let mut keep = true;
    let (va, orig) = core.loaded().map(|l| {
        let o = l.current.and_then(|f| l.fns.get(&f)).and_then(|st| st.disasm.ready()).and_then(|doc| doc.d.by_rva.get(&d.rva).and_then(|i| match doc.d.items.get(*i) { Some(crate::model::disasm::Item::Insn(x)) => Some(format!("{}   {} {}", x.bytes, x.mnem, x.ops)), _ => None }));
        (l.md.image_base + d.rva, o.unwrap_or_default())
    }).unwrap_or_default();
    egui::Window::new("Patch").collapsible(false).anchor(egui::Align2::CENTER_TOP, [0.0, 90.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.label(RichText::new(format!("At {}", crate::util::hex(va))).color(p.muted));
        if !orig.is_empty() { ui.label(RichText::new(format!("now: {orig}")).monospace().color(p.muted)); }
        ui.horizontal(|ui| {
            ui.selectable_value(&mut d.mode, PatchMode::Asm, "Assemble");
            ui.selectable_value(&mut d.mode, PatchMode::Bytes, "Bytes");
        });
        let hint = if d.mode == PatchMode::Asm { "e.g. jmp 0x140012345 ; xor eax, eax ; mov eax, 1" } else { "hex bytes, e.g. 90 90 or EB05" };
        let r = ui.add(egui::TextEdit::singleline(&mut d.text).hint_text(hint).font(egui::TextStyle::Monospace).desired_width(440.0));
        if !r.has_focus() && !d.busy { r.request_focus(); }
        ui.label(RichText::new(if d.mode == PatchMode::Asm { "Jumps and calls take absolute addresses. The end of the last overwritten instruction is filled with NOPs." } else { "Overwrites exactly these bytes." }).small().color(p.faint));
        if !d.error.is_empty() { ui.colored_label(p.bad, &d.error); }
        let enter = ui.input(|i| i.key_pressed(Key::Enter));
        ui.horizontal(|ui| {
            if d.busy { ui.spinner(); }
            if ui.add_enabled(!d.busy, super::widgets::primary(ui.ctx(), "Patch")).clicked() || (enter && !d.busy) {
                core.dialogs.patch = Some(d.clone());
                acts.push(Action::Patch(PatchAct::Submit));
            }
            if ui.button("Cancel").clicked() { keep = false; }
        });
        ui.label(RichText::new("The file on disk is not changed: Edit > Patch program > Apply patches to a file writes a copy.").small().color(p.faint));
    });
    if esc(ctx) { keep = false; }
    if keep && core.dialogs.patch.is_none() { core.dialogs.patch = Some(d); }
    else if !keep { core.dialogs.patch = None; }
}

/// Every recorded patch with its old / new bytes and disassembly; jump, undo, apply to a file.
pub fn patch_list(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    use crate::app::patches::PatchAct;
    if !core.dialogs.patch_list { return; }
    let mut open = true;
    let (base, list) = core.loaded().map(|l| (l.md.image_base, l.md.patches.values().cloned().collect::<Vec<_>>())).unwrap_or_default();
    egui::Window::new("Patches").open(&mut open).default_width(640.0).show(ctx, |ui| {
        let p = pal(ui.ctx());
        if list.is_empty() { ui.label(RichText::new("No patches. Right-click an instruction > Patch.").color(p.muted)); }
        egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
            for x in &list {
                ui.horizontal(|ui| {
                    if ui.link(crate::util::hex(base + x.rva)).clicked() { acts.push(Action::Goto(x.rva)); }
                    ui.label(RichText::new(format!("{} byte{}  ·  {}  ·  {}", x.size, if x.size == 1 { "" } else { "s" }, x.kind, x.ts)).color(p.muted));
                    if ui.small_button("Undo").clicked() { acts.push(Action::Patch(PatchAct::Undo(x.rva))); }
                });
                ui.label(RichText::new(format!("  was  {:<30} {}", x.old, if x.kind == "bytes" { "" } else { &x.old_asm })).monospace().color(p.muted));
                ui.label(RichText::new(format!("  now  {:<30} {}", x.new, if x.kind == "bytes" { "" } else { &x.new_asm })).monospace().color(p.warn));
                ui.add_space(4.0);
            }
        });
        ui.separator();
        ui.horizontal(|ui| {
            if ui.add_enabled(!list.is_empty(), super::widgets::primary(ui.ctx(), "Apply patches to a file...")).clicked() { acts.push(Action::Patch(PatchAct::Apply)); }
            ui.label(RichText::new("Writes a patched copy with the checksum fixed; the analysed file is not changed.").small().color(p.faint));
        });
    });
    if !open { core.dialogs.patch_list = false; }
}

/// The generated YARA rule: text, how it was verified, Copy / Save.
pub fn yara_rule(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    use crate::app::slot::Slot;
    use crate::app::yara::YaraAct;
    let Some(l) = core.loaded() else { return };
    if !l.extra.yara_gen.open { return; }
    let title = l.extra.yara_gen.title.clone();
    let mut open = true;
    let state = match &l.extra.yara_gen.rule { Slot::Ready(r) => Ok(Some(r.clone())), Slot::Failed(e) => Err(e.message.clone()), _ => Ok(None) };
    egui::Window::new(title).id(egui::Id::new("yara_rule")).open(&mut open).default_width(720.0).default_height(520.0).show(ctx, |ui| {
        let p = pal(ui.ctx());
        match state {
            Ok(None) => { ui.horizontal(|ui| { ui.spinner(); ui.label("Generating and verifying..."); }); }
            Err(e) => { ui.colored_label(p.bad, e); }
            Ok(Some((rule, notes))) => {
                for n in notes.lines() { ui.label(RichText::new(n.trim_start_matches("// ")).color(if n.contains("NOT") { p.bad } else { p.good })); }
                ui.horizontal(|ui| {
                    if ui.add(super::widgets::primary(ui.ctx(), "Copy")).clicked() { ui.ctx().copy_text(rule.clone()); }
                    if ui.button("Save...").clicked() { acts.push(Action::Yara(YaraAct::Save)); }
                });
                egui::ScrollArea::both().max_height(460.0).show(ui, |ui| {
                    let mut t = rule.clone();
                    ui.add(egui::TextEdit::multiline(&mut t).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).interactive(true));
                });
            }
        }
    });
    if !open { acts.push(Action::Yara(YaraAct::Close)); }
}
