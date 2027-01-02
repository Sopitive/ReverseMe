//! reverseme-live's window, laid out like Cheat Engine's main form: the process bar, the scan results (left) beside the
//! scan controls (right), the address list along the bottom; Open process / Launch / Add address / Memory view windows.
use super::app::{needs_value, type_label, Entry, Live, FIRST_MODES, NEXT_MODES, PAGE, TYPES};
use crate::ui::theme::pal;
use egui::{Color32, Context, RichText};
use std::time::Duration;

pub fn draw(ctx: &Context, l: &mut Live) {
    let p = pal(ctx);
    l.tick();
    super::x64::keys(ctx, l);
    // the window title, x64dbg's way
    let title = match l.pid {
        Some(pid) => format!("{} - PID: {pid}{}{} - ReverseMe Live", l.proc_name,
            l.module_of(l.dbg.rip).filter(|_| l.dbg.attached && l.dbg.state == "stopped").map(|m| format!(" - Module: {}", m.0)).unwrap_or_default(),
            if l.dbg.attached && l.dbg.tid != 0 { format!(" - Thread: {}", l.dbg.tid) } else { String::new() }),
        None => "ReverseMe Live".into(),
    };
    if title != l.x.title { ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone())); l.x.title = title; }
    egui::TopBottomPanel::top("live-top").show(ctx, |ui| {
        super::x64::menus(ui, l);
        super::x64::toolbar(ui, l);
        super::rec::bar(ui, l);
        super::exceptions::exception_bar(ui, l);
        if !l.error.is_empty() {
            ui.horizontal(|ui| {
                ui.colored_label(p.bad, &l.error);
                if ui.small_button("x").clicked() { l.error.clear(); }
                if l.client.is_none() && ui.small_button("Reconnect").clicked() { l.connect(); }
            });
        }
        super::x64::tab_strip(ui, l);
    });
    egui::TopBottomPanel::bottom("live-status").show(ctx, |ui| super::x64::status_bar(ui, l));
    egui::TopBottomPanel::bottom("live-cmd").show(ctx, |ui| super::x64::command_bar(ui, l));
    match l.tab {
        super::cpu::Tab::Scanner => {
            egui::TopBottomPanel::bottom("live-list").resizable(true).default_height(260.0).show(ctx, |ui| address_list(ui, l));
            egui::SidePanel::right("live-scan").resizable(true).default_width(330.0).show(ctx, |ui| scan_controls(ui, l));
            egui::CentralPanel::default().show(ctx, |ui| results(ui, l));
        }
        super::cpu::Tab::Cpu => { egui::CentralPanel::default().show(ctx, |ui| super::cpu::cpu_tab(ui, l)); }
        super::cpu::Tab::Breakpoints => { egui::CentralPanel::default().show(ctx, |ui| super::cpu::bps_tab(ui, l)); }
        super::cpu::Tab::Trace => { egui::CentralPanel::default().show(ctx, |ui| super::rec::trace_tab(ui, l)); }
        super::cpu::Tab::Log => { egui::CentralPanel::default().show(ctx, |ui| super::cpu::log_tab(ui, l)); }
        super::cpu::Tab::Patches => { egui::CentralPanel::default().show(ctx, |ui| super::cpu::patches_tab(ui, l)); }
        super::cpu::Tab::Notes => { egui::CentralPanel::default().show(ctx, |ui| super::notes::notes_tab(ui, l)); }
        super::cpu::Tab::Memory => { egui::CentralPanel::default().show(ctx, |ui| super::views::memmap_tab(ui, l)); }
        super::cpu::Tab::Modules => { egui::CentralPanel::default().show(ctx, |ui| super::views::modules_tab(ui, l)); }
        super::cpu::Tab::Threads => { egui::CentralPanel::default().show(ctx, |ui| super::views::threads_tab(ui, l)); }
        super::cpu::Tab::Symbols => { egui::CentralPanel::default().show(ctx, |ui| super::views::symbols_tab(ui, l)); }
        super::cpu::Tab::Stack => { egui::CentralPanel::default().show(ctx, |ui| super::views::callstack_tab(ui, l)); }
        super::cpu::Tab::Refs => { egui::CentralPanel::default().show(ctx, |ui| super::views::refs_tab(ui, l)); }
        super::cpu::Tab::Pointers => { egui::CentralPanel::default().show(ctx, |ui| super::ptrscan::pointers_tab(ui, l)); }
        super::cpu::Tab::Structure => { egui::CentralPanel::default().show(ctx, |ui| super::structs::structure_tab(ui, l)); }
        super::cpu::Tab::Profile => { egui::CentralPanel::default().show(ctx, |ui| super::profile::profile_tab(ui, l)); }
    }
    super::cpu::windows(ctx, l);
    super::x64::windows(ctx, l);
    super::rec::windows(ctx, l);
    procs_window(ctx, l);
    launch_window(ctx, l);
    add_window(ctx, l);
    mem_window(ctx, l);
    super::script::script_window(ctx, l);
    super::notes::note_window(ctx, l);
    super::views::views_windows(ctx, l);
    super::exceptions::exception_window(ctx, l);
    if let Some((t, at)) = &l.toast {
        if at.elapsed() < Duration::from_secs(3) {
            egui::Area::new(egui::Id::new("live-toast")).anchor(egui::Align2::RIGHT_BOTTOM, [-16.0, -16.0]).show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| { ui.add(egui::Label::new(t.as_str()).extend()); });
            });
        }
    }
    ctx.request_repaint_after(Duration::from_millis(if l.scan.running || l.pending.is_some() || l.dbg.line_step.is_some() || l.views.ref_running || l.dbg.dec_pending.is_some() || l.prof.running || l.ptrs.running { 50 } else { 250 }));
}

fn scan_controls(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    let attached = l.pid.is_some();
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if !l.scan.started {
            if ui.add_enabled(attached && !l.scan.running, egui::Button::new("First Scan")).clicked() { l.scan(true); }
        } else {
            if ui.add_enabled(!l.scan.running, egui::Button::new("New Scan")).clicked() { l.new_scan(); }
            if ui.add_enabled(attached && !l.scan.running, egui::Button::new("Next Scan")).clicked() { l.scan(false); }
        }
        if ui.add_enabled(l.scan.can_undo && !l.scan.running, egui::Button::new("Undo Scan")).clicked() { l.undo_scan(); }
    });
    if l.scan.running {
        let f = if l.scan.total > 0 { l.scan.done as f32 / l.scan.total as f32 } else { 0.0 };
        ui.horizontal(|ui| {
            ui.add(egui::ProgressBar::new(f.min(1.0)).desired_width(220.0).show_percentage());
            if ui.small_button("Cancel").clicked() { let _ = l.call("scan_cancel", serde_json::json!({})); }
        });
    }
    ui.separator();
    let modes: &[(&str, &str)] = if l.scan.started { &NEXT_MODES } else { &FIRST_MODES };
    if !modes.iter().any(|m| m.0 == l.form.mode) { l.form.mode = "exact".into(); }
    let show_value = needs_value(&l.form.mode);
    egui::Grid::new("scan-form").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
        ui.label("Value:");
        ui.add_enabled_ui(show_value, |ui| {
            ui.horizontal(|ui| {
                let r = ui.add(egui::TextEdit::singleline(&mut l.form.value).desired_width(170.0).font(egui::TextStyle::Monospace));
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && attached && !l.scan.running { l.scan(!l.scan.started); }
                ui.checkbox(&mut l.form.hex, "Hex");
            });
        });
        ui.end_row();
        if l.form.mode == "between" {
            ui.label("and:");
            ui.add(egui::TextEdit::singleline(&mut l.form.value2).desired_width(170.0).font(egui::TextStyle::Monospace));
            ui.end_row();
        }
        ui.label("Scan type:");
        egui::ComboBox::from_id_salt("mode").width(200.0).selected_text(modes.iter().find(|m| m.0 == l.form.mode).map(|m| m.1).unwrap_or("")).show_ui(ui, |ui| {
            for (k, n) in modes { ui.selectable_value(&mut l.form.mode, k.to_string(), *n); }
        });
        ui.end_row();
        ui.label("Value type:");
        ui.add_enabled_ui(!l.scan.started, |ui| {
            egui::ComboBox::from_id_salt("type").width(200.0).selected_text(type_label(&l.form.ty)).show_ui(ui, |ui| {
                for (k, n) in TYPES { ui.selectable_value(&mut l.form.ty, k.to_string(), n); }
            });
        });
        ui.end_row();
    });
    ui.separator();
    ui.label(RichText::new("Memory scan options").color(p.muted));
    ui.add_enabled_ui(!l.scan.started, |ui| {
        ui.checkbox(&mut l.form.writable_only, "Writable memory only");
        ui.checkbox(&mut l.form.fast, "Fast scan (aligned to the value's size)");
    });
    if !l.scan.error.is_empty() { ui.colored_label(p.bad, &l.scan.error); }
    ui.add_space(8.0);
    ui.label(RichText::new("Enter scans. Double-click a result to add it to the address list below.").color(p.muted).size(11.5));
}

fn results(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    let pages = ((l.scan.count as usize) + PAGE - 1) / PAGE;
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("Found: {}", l.scan.count)).strong());
        if l.scan.count > 0 && l.scan.rows.is_empty() && !l.scan.running { ui.label(RichText::new("(a snapshot: narrow it with a next scan)").color(p.muted)); }
        if pages > 1 {
            if ui.add_enabled(l.scan.page > 0, egui::Button::new("<")).clicked() { l.scan.page -= 1; l.load_page(); }
            ui.label(format!("page {} of {}", l.scan.page + 1, pages));
            if ui.add_enabled(l.scan.page + 1 < pages, egui::Button::new(">")).clicked() { l.scan.page += 1; l.load_page(); }
        }
    });
    let mono = egui::TextStyle::Monospace;
    let mut add: Option<usize> = None;
    egui_extras::TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::initial(190.0)).column(egui_extras::Column::initial(210.0).clip(true)).column(egui_extras::Column::remainder().clip(true))
        .header(20.0, |mut h| { h.col(|ui| { ui.strong("Address"); }); h.col(|ui| { ui.strong("Value"); }); h.col(|ui| { ui.strong("Previous"); }); })
        .body(|body| {
            let rows = l.scan.rows.clone();
            body.rows(18.0, rows.len(), |mut row| {
                let i = row.index();
                let r = &rows[i];
                row.set_selected(l.scan.selected == Some(i));
                let changed = !r.prev.is_empty() && r.value != r.prev;
                row.col(|ui| { ui.label(RichText::new(l.pretty_addr(&r.addr)).text_style(mono.clone())); });
                row.col(|ui| { ui.add(egui::Label::new(RichText::new(&r.value).text_style(mono.clone()).color(if changed { Color32::from_rgb(230, 80, 80) } else { p.text })).truncate()); });
                row.col(|ui| { ui.add(egui::Label::new(RichText::new(&r.prev).text_style(mono.clone()).color(p.muted)).truncate()); });
                let resp = row.response();
                if resp.clicked() { l.scan.selected = Some(i); }
                if resp.double_clicked() { add = Some(i); }
            });
        });
    if let Some(i) = add { l.add_result(i); }
}

fn address_list(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        ui.strong("Address list");
        if ui.button("Add address manually").clicked() {
            l.add_dialog = Some(Entry { description: "No description".into(), addr: String::new(), ty: "4bytes".into(), len: 0, active: false, freeze_value: String::new(), value: String::new(), resolved: String::new(), id: 0, ..Default::default() });
        }
        if ui.button("Add script").on_hover_text("A Cheat Engine auto-assembler script: its checkbox runs [ENABLE] / [DISABLE] in the process").clicked() { l.open_script(None); }
        if ui.button("Add group").on_hover_text("A header to group entries under (Tab / Shift+Tab or right-click moves an entry into / out of the group above)").clicked() { l.add_group("New group"); }
        if let Some(i) = l.entry_sel.filter(|&i| l.entries.get(i).map(|e| e.is_script()).unwrap_or(false)) {
            if ui.button("Delete").clicked() { l.remove_entry(i); }
            if ui.button("Edit script").clicked() { l.open_script(Some(i)); }
        } else if let Some(i) = l.entry_sel {
            if ui.button("Delete").clicked() { l.remove_entry(i); }
            if ui.button("Browse this memory").clicked() { let a = l.entries.get(i).map(|e| e.addr.clone()).unwrap_or_default(); l.open_mem(&a); }
            if let Some(e) = l.entries.get(i).cloned() {
                let w = match e.ty.as_str() { "byte" => 1, "2bytes" => 2, "4bytes" | "float" => 4, _ => 8 };
                let at = if e.resolved.is_empty() { e.addr.clone() } else { e.resolved.clone() };
                if ui.button("Find out what writes this").on_hover_text("A hardware breakpoint that counts every instruction writing here (the debugger attaches if needed)").clicked() { l.find_what(at.clone(), "write", w); }
                if ui.button("... what accesses this").clicked() { l.find_what(at.clone(), "access", w); }
                if ui.button("Find pointers to this").clicked() { let a = super::app::hexv(&serde_json::json!(at)); l.ptr_for(a, &e.ty); }
                if ui.button("Show as structure").clicked() { l.struct_at(&e.addr); }
            }
        }
        if l.dirty { ui.label(RichText::new("(not saved)").color(p.muted)); }
    });
    let mono = egui::TextStyle::Monospace;
    let mut toggle: Option<(usize, bool)> = None;
    let mut commit: Option<(usize, String, String)> = None;
    let mut open_script: Option<usize> = None;
    let (mut mem_at, mut cpu_at): (Option<u64>, Option<u64>) = (None, None);
    let mut hexset: Option<(usize, bool)> = None;
    // the rows not hidden by a collapsed group
    let vis: Vec<usize> = (0..l.entries.len()).filter(|&i| !l.hidden(i)).collect();
    let n = vis.len();
    l.onscreen_value.clear();   // the render below refills it with the value rows actually drawn (for the value refresh tick)
    let mut collapse: Option<usize> = None;
    let mut indent: Option<(usize, bool)> = None;
    egui_extras::TableBuilder::new(ui).id_salt("live-addrlist").striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::exact(52.0)).column(egui_extras::Column::initial(220.0)).column(egui_extras::Column::initial(200.0))
        .column(egui_extras::Column::initial(110.0)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["Active", "Description", "Address", "Type", "Value"] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(20.0, n, |mut row| {
                let i = vis[row.index()];
                let e = l.entries[i].clone();
                if e.is_value() { l.onscreen_value.push(i); }   // this row is on screen: its value is read next tick
                row.set_selected(l.entry_sel == Some(i));
                let script = e.is_script();
                row.col(|ui| {
                    let mut on = e.active;
                    let tip = if script { "Enable: run the script's [ENABLE] section in the process (unticking runs [DISABLE])" } else { "Freeze: keep writing this value" };
                    if ui.checkbox(&mut on, "").on_hover_text(tip).changed() { toggle = Some((i, on)); }
                });
                let cols = if e.group {
                    [("description", e.description.clone()), ("addr", String::new()), ("type", "Group".to_string()), ("value", String::new())]
                } else if script {
                    [("description", e.description.clone()), ("addr", String::new()), ("type", "Script".to_string()), ("value", "<script>".to_string())]
                } else {
                    let shown = if e.hex { e.value.trim().parse::<i64>().map(|v| format!("{:X}", v)).unwrap_or_else(|_| e.value.clone()) } else { e.value.clone() };
                    [("description", e.description.clone()), ("addr", e.addr.clone()), ("type", type_label(&e.ty).to_string()), ("value", shown)]
                };
                for (col, text) in cols {
                    row.col(|ui| {
                        if col == "description" {   // nesting: indent, and a group's open / closed arrow
                            ui.add_space(e.depth as f32 * 16.0);
                            if e.group && ui.add(egui::Button::new(if e.collapsed { "▶" } else { "▼" }).small().frame(false)).clicked() { collapse = Some(i); }
                        }
                        if e.group && col != "description" { return; }
                        if e.group && l.editing.as_ref().map(|(ri, c, _)| *ri != i || c != "description").unwrap_or(true) {
                            let lab = ui.add(egui::Label::new(RichText::new(&text).strong()).truncate().sense(egui::Sense::click()));
                            if lab.clicked() { l.entry_sel = Some(i); }
                            if lab.double_clicked() { l.editing = Some((i, "description".into(), text.clone())); }
                        } else if script && col != "description" || script && l.editing.as_ref().map(|(ri, c, _)| *ri != i || c != "description").unwrap_or(true) {
                            let color = if e.active { p.accent } else { p.text };
                            let lab = ui.add(egui::Label::new(RichText::new(&text).text_style(mono.clone()).color(color)).truncate().sense(egui::Sense::click()));
                            if lab.clicked() { l.entry_sel = Some(i); }
                            if lab.double_clicked() { open_script = Some(i); }
                        } else if let Some((ri, c, t)) = l.editing.as_mut().filter(|(ri, c, _)| *ri == i && c == col) {
                            let _ = ri;
                            if col == "type" {
                                let mut ty = t.clone();
                                egui::ComboBox::from_id_salt(("ety", i)).selected_text(type_label(&ty)).show_ui(ui, |ui| { for (k, n2) in TYPES { ui.selectable_value(&mut ty, k.to_string(), n2); } });
                                if ty != *t { commit = Some((i, c.clone(), ty)); }
                            } else {
                                let r = ui.add(egui::TextEdit::singleline(t).font(mono.clone()));
                                r.request_focus();
                                if ui.input(|inp| inp.key_pressed(egui::Key::Enter)) { commit = Some((i, c.clone(), t.clone())); }
                                if ui.input(|inp| inp.key_pressed(egui::Key::Escape)) { commit = Some((i, "cancel".into(), String::new())); }
                            }
                        } else {
                            let color = if col == "value" && e.active { p.accent } else { p.text };
                            let lab = ui.add(egui::Label::new(RichText::new(&text).text_style(mono.clone()).color(color)).sense(egui::Sense::click()));
                            if lab.clicked() { l.entry_sel = Some(i); }
                            if lab.double_clicked() { l.editing = Some((i, col.to_string(), if col == "type" { e.ty.clone() } else { text.clone() })); }
                            if col == "addr" && !e.resolved.is_empty() && e.resolved != e.addr { lab.on_hover_text(format!("= {}", e.resolved)); }
                        }
                    });
                }
                let resp = row.response();
                if resp.clicked() { l.entry_sel = Some(i); }
                let can_in = i > 0 && (0..i).rev().find(|&k| l.entries[k].depth <= e.depth).map(|k| l.entries[k].group || l.entries[k].depth < e.depth).unwrap_or(false);
                if e.group || script {
                    resp.context_menu(|ui| {
                        if can_in && ui.button("Move into the group above  (Tab)").clicked() { indent = Some((i, true)); ui.close_menu(); }
                        if e.depth > 0 && ui.button("Move out of its group  (Shift+Tab)").clicked() { indent = Some((i, false)); ui.close_menu(); }
                        if e.group && ui.button("Rename").clicked() { l.editing = Some((i, "description".into(), e.description.clone())); ui.close_menu(); }
                        if script && ui.button("Edit script").clicked() { open_script = Some(i); ui.close_menu(); }
                    });
                }
                if !script && !e.group {
                    let ra = super::app::hexv(&serde_json::json!(e.resolved));
                    resp.context_menu(|ui| {
                        if ra != 0 { super::addr::copy_menu(ui, l, ra); }
                        if ui.button("Copy the expression").on_hover_text(e.addr.clone()).clicked() { ui.ctx().copy_text(e.addr.clone()); ui.close_menu(); }
                        if ra != 0 && ui.button("Browse this memory").clicked() { mem_at = Some(ra); ui.close_menu(); }
                        if ra != 0 && ui.button("Disassemble here").clicked() { cpu_at = Some(ra); ui.close_menu(); }
                        ui.separator();
                        if can_in && ui.button("Move into the group above  (Tab)").clicked() { indent = Some((i, true)); ui.close_menu(); }
                        if e.depth > 0 && ui.button("Move out of its group  (Shift+Tab)").clicked() { indent = Some((i, false)); ui.close_menu(); }
                        let mut hex = e.hex;
                        if ui.checkbox(&mut hex, "Show as hex").changed() { hexset = Some((i, hex)); ui.close_menu(); }
                    });
                }
            });
        });
    if let Some((i, on)) = toggle { l.freeze(i, on); }
    if let Some(i) = open_script { l.entry_sel = Some(i); l.open_script(Some(i)); }
    if let Some(a) = mem_at { l.open_mem(&format!("0x{a:X}")); }
    if let Some(i) = collapse { l.entries[i].collapsed = !l.entries[i].collapsed; l.dirty = true; }
    if let Some((i, d)) = indent { l.indent(i, d); }
    if let Some((i, h)) = hexset { l.entries[i].hex = h; l.dirty = true; }
    if let Some(i) = l.entry_sel.filter(|_| l.editing.is_none() && !ui.ctx().wants_keyboard_input()) {
        if ui.input_mut(|inp| inp.consume_key(egui::Modifiers::SHIFT, egui::Key::Tab)) { l.indent(i, false); }
        else if ui.input_mut(|inp| inp.consume_key(egui::Modifiers::NONE, egui::Key::Tab)) { l.indent(i, true); }
    }
    if let Some(a) = cpu_at { l.goto_cpu(a); }
    if let Some((i, col, text)) = commit {
        l.editing = None;
        match col.as_str() {
            "description" => { l.entries[i].description = text; l.dirty = true; }
            "addr" => { l.entries[i].addr = text.trim().to_string(); l.dirty = true; if l.entries[i].active { l.freeze(i, true); } }
            "type" => { l.entries[i].ty = text; l.dirty = true; }
            "value" => l.set_entry_value(i, text),
            _ => {}
        }
    }
    if l.entry_sel.is_some() && l.editing.is_none() && ui.input(|i| i.key_pressed(egui::Key::Delete)) { let i = l.entry_sel.unwrap(); l.remove_entry(i); }
}

fn procs_window(ctx: &Context, l: &mut Live) {
    if !l.show_procs { return; }
    let mut open = true;
    let mut pick: Option<(i64, String)> = None;
    egui::Window::new("Open process").open(&mut open).default_width(560.0).default_height(460.0).show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut l.proc_filter).hint_text("filter by name").desired_width(240.0));
            if ui.button("Refresh").clicked() { l.refresh_procs(); }
        });
        let q = l.proc_filter.to_lowercase();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (pid, name, cmd) in l.procs.iter().filter(|(_, n, c)| q.is_empty() || n.to_lowercase().contains(&q) || c.to_lowercase().contains(&q)) {
                let exe = name.to_lowercase().ends_with(".exe");
                let r = ui.selectable_label(false, RichText::new(format!("{:>7}  {}", pid, name)).monospace().strong().color(if exe { pal(ctx).accent } else { pal(ctx).text }));
                let r = r.on_hover_text(cmd);
                if r.double_clicked() || r.clicked() { pick = Some((*pid, name.clone())); }
            }
        });
        ui.label(RichText::new("Windows programs (.exe) are highlighted. Linux lets this app read programs it started (Launch) or, with ptrace permission, any of yours.").color(pal(ctx).muted).size(11.5));
    });
    if let Some((pid, name)) = pick { l.attach(pid, name); if l.pid == Some(pid) { l.show_procs = false; } }
    if !open { l.show_procs = false; }
}

fn launch_window(ctx: &Context, l: &mut Live) {
    if !l.show_launch { return; }
    let mut open = true;
    let mut go = false;
    egui::Window::new("Launch a program").open(&mut open).default_width(560.0).show(ctx, |ui| {
        egui::Grid::new("launch").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
            ui.label("Program:");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut l.settings.launch_exe).desired_width(340.0));
                if ui.button("Browse...").clicked() { if let Some(f) = rfd::FileDialog::new().pick_file() { l.settings.launch_exe = f.to_string_lossy().into_owned(); } }
            });
            ui.end_row();
            ui.label("Arguments:");
            ui.add(egui::TextEdit::singleline(&mut l.settings.launch_args).desired_width(340.0));
            ui.end_row();
            if !cfg!(windows) {
            ui.label("");
            ui.checkbox(&mut l.settings.launch_wine, "Start it with wine (a Windows program)");
            ui.end_row();
            ui.label("WINEPREFIX:");
            ui.add_enabled(l.settings.launch_wine, egui::TextEdit::singleline(&mut l.settings.launch_prefix).desired_width(340.0).hint_text("empty: wine's default (~/.wine)"));
            ui.end_row();
            }
            ui.label("");
            ui.checkbox(&mut l.settings.launch_debug, "Debug it from the start").on_hover_text("The debugger is attached before the program's first instruction: breakpoints saved for its modules are set before its code runs, and every exception is caught");
            ui.end_row();
            ui.label("");
            ui.add_enabled(l.settings.launch_debug, egui::Checkbox::new(&mut l.settings.launch_break_entry, "Stop at the entry point"));
            ui.end_row();
        });
        if !cfg!(windows) { ui.label(RichText::new("Do not point this at a Proton / Steam prefix with the system wine: use the game's own launcher and Open process instead.").color(pal(ctx).muted).size(11.5)); }
        if ui.add_enabled(!l.settings.launch_exe.trim().is_empty(), crate::ui::widgets::primary(ui.ctx(), if l.settings.launch_debug { "Launch under the debugger" } else { "Launch and attach" })).clicked() { go = true; }
    });
    if go { l.show_launch = false; l.launch(); }
    if !open { l.show_launch = false; }
}

fn add_window(ctx: &Context, l: &mut Live) {
    let Some(mut e) = l.add_dialog.take() else { return };
    let mut keep = true;
    egui::Window::new("Add address").collapsible(false).show(ctx, |ui| {
        egui::Grid::new("add").num_columns(2).show(ui, |ui| {
            ui.label("Address:"); ui.add(egui::TextEdit::singleline(&mut e.addr).hint_text("game.exe+1234, 0x1400080A0, [[game.exe+10]+8]+4").desired_width(300.0)); ui.end_row();
            ui.label("Description:"); ui.add(egui::TextEdit::singleline(&mut e.description).desired_width(300.0)); ui.end_row();
            ui.label("Type:");
            egui::ComboBox::from_id_salt("add-type").selected_text(type_label(&e.ty)).show_ui(ui, |ui| { for (k, n) in TYPES { ui.selectable_value(&mut e.ty, k.to_string(), n); } });
            ui.end_row();
            if matches!(e.ty.as_str(), "string" | "wstring" | "aob") {
                let mut len = e.len.to_string();
                ui.label("Length (bytes):"); ui.add(egui::TextEdit::singleline(&mut len).desired_width(80.0)); ui.end_row();
                e.len = len.trim().parse().unwrap_or(e.len);
            }
        });
        ui.horizontal(|ui| {
            if ui.add_enabled(!e.addr.trim().is_empty(), egui::Button::new("OK")).clicked() { l.entries.push(e.clone()); l.dirty = true; keep = false; }
            if ui.button("Cancel").clicked() { keep = false; }
        });
    });
    if keep { l.add_dialog = Some(e); }
}

fn mem_window(ctx: &Context, l: &mut Live) {
    if !l.mem.open { return; }
    let mut open = true;
    let p = pal(ctx);
    let mut write: Option<(usize, String)> = None;
    egui::Window::new("Memory view").open(&mut open).default_width(720.0).default_height(520.0).show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.label("Go to:");
            let r = ui.add(egui::TextEdit::singleline(&mut l.mem.addr_text).desired_width(260.0).font(egui::TextStyle::Monospace));
            if (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) | ui.button("Go").clicked() { l.goto_mem(); }
            if ui.button("-0x100").clicked() { l.mem.addr = l.mem.addr.saturating_sub(0x100); l.mem.prev.clear(); l.read_mem(); }
            if ui.button("+0x100").clicked() { l.mem.addr += 0x100; l.mem.prev.clear(); l.read_mem(); }
        });
        if !l.mem.error.is_empty() { ui.colored_label(p.bad, &l.mem.error); }
        ui.label(RichText::new("Bytes that changed in the last second are red. Click a byte to type a new value (hex), Enter writes it.").color(p.muted).size(11.5));
        let font = egui::FontId::monospace(13.0);
        let shown = egui::ScrollArea::vertical().show(ui, |ui| {
            for row in 0..(l.mem.bytes.len() / 16) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.label(RichText::new(l.pretty_addr(&format!("0x{:X}", l.mem.addr + row as u64 * 16))).font(font.clone()).color(p.addr));
                    for c in 0..16 {
                        let i = row * 16 + c;
                        if let Some((ei, t)) = l.mem.edit.as_mut().filter(|(ei, _)| *ei == i) {
                            let r = ui.add(egui::TextEdit::singleline(t).desired_width(18.0).font(font.clone()));
                            r.request_focus();
                            if ui.input(|inp| inp.key_pressed(egui::Key::Enter)) { write = Some((*ei, t.clone())); }
                            continue;
                        }
                        let recent = l.mem.changed_at.get(i).copied().flatten().map(|t| t.elapsed() < Duration::from_secs(1)).unwrap_or(false);
                        let b = l.mem.bytes[i];
                        let r = ui.add(egui::Label::new(RichText::new(format!("{b:02X}")).font(font.clone()).color(if recent { Color32::from_rgb(230, 80, 80) } else { p.text })).sense(egui::Sense::click()));
                        if r.clicked() { l.mem.edit = Some((i, format!("{b:02X}"))); }
                    }
                    let ascii: String = l.mem.bytes[row * 16..row * 16 + 16].iter().map(|&b| if (0x20..0x7F).contains(&b) { b as char } else { '.' }).collect();
                    ui.label(RichText::new(ascii).font(font.clone()).color(p.muted));
                });
            }
        });
        // the wheel at the top or the bottom goes on through memory
        let wheel = if ui.rect_contains_pointer(shown.inner_rect) { ui.input(|i| i.raw_scroll_delta.y) } else { 0.0 };
        let top = shown.state.offset.y;
        if wheel > 0.0 && top <= 0.5 { l.mem.addr = l.mem.addr.saturating_sub(0x40); l.mem.prev.clear(); l.mem.edit = None; l.read_mem(); }
        else if wheel < 0.0 && top + shown.inner_rect.height() >= shown.content_size.y - 0.5 { l.mem.addr += 0x40; l.mem.prev.clear(); l.mem.edit = None; l.read_mem(); }
    });
    if let Some((i, t)) = write { l.mem.edit = None; l.write_mem_byte(i, &t); }
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) { l.mem.edit = None; }
    if !open { l.mem.open = false; }
}

/// The Table menu (Cheat Engine's tables: .rmlt and .CT).
pub fn table_menu(ui: &mut egui::Ui, l: &mut Live) {
    ui.menu_button("Table", |ui| {
        if ui.button("New table").on_hover_text("Clear the address list (frozen values are released, enabled scripts disabled)").clicked() {
            for i in (0..l.entries.len()).rev() { if l.entries[i].active && !l.entries[i].group { l.freeze(i, false); } }
            l.entries.clear(); l.table_path.clear(); l.table_lua.clear(); l.dirty = false; ui.close_menu();
        }
        if ui.button("Open table...  (.rmlt or Cheat Engine .CT)").clicked() {
            if let Some(f) = rfd::FileDialog::new().add_filter("Tables", &["rmlt", "json", "CT", "ct"]).pick_file() { l.load_table(&f.to_string_lossy()); }
            ui.close_menu();
        }
        if ui.button("Import a Cheat Engine table into this one...").on_hover_text("Adds its entries, pointers, groups and auto-assembler scripts to the list").clicked() {
            if let Some(f) = rfd::FileDialog::new().add_filter("Cheat Engine table", &["CT", "ct"]).pick_file() { l.import_ct(&f.to_string_lossy(), false); }
            ui.close_menu();
        }
        ui.separator();
        if !l.table_path.is_empty() && ui.button("Save table").clicked() { let p2 = l.table_path.clone(); l.save_table(&p2); ui.close_menu(); }
        if ui.button("Save table as...").clicked() {
            if let Some(f) = rfd::FileDialog::new().add_filter("ReverseMe live table", &["rmlt"]).set_file_name("table.rmlt").save_file() { l.save_table(&f.to_string_lossy()); }
            ui.close_menu();
        }
        if ui.button("Export as a Cheat Engine table (.CT)...").clicked() {
            if let Some(f) = rfd::FileDialog::new().add_filter("Cheat Engine table", &["CT"]).set_file_name("table.CT").save_file() { l.export_ct(&f.to_string_lossy()); }
            ui.close_menu();
        }
        ui.separator();
        if ui.button("Add address...").clicked() { l.add_dialog = Some(Entry { description: "No description".into(), ty: "4bytes".into(), ..Default::default() }); ui.close_menu(); }
        if ui.button("Add auto-assembler script...").clicked() { l.open_script(None); ui.close_menu(); }
        if ui.button("Add group").clicked() { l.add_group("New group"); ui.close_menu(); }
    });
}
