//! A function tab: header, view-mode switch, and the chosen view.
use super::theme::pal;
use super::{asm, cfg, code};
use crate::app::action::Action;
use crate::app::core::{FnMode, FnState, Loaded, Pane};
use crate::app::slot::Slot;
use crate::model::ModuleData;
use egui::{RichText, Ui};

pub fn show(ui: &mut Ui, l: &mut Loaded, rva: u64, bookmarked: bool, minimap: bool, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let md = l.md.clone();
    let Some(f) = md.find(rva) else { return };
    let active = l.current == Some(rva);
    let st = l.fns.entry(rva).or_insert_with(FnState::new);
    // title row: the name (click to rename), its facts, library badge, bookmark star on the right
    ui.add_space(2.0);
    ui.horizontal_wrapped(|ui| {
        let name = RichText::new(&f.name).family(egui::FontFamily::Monospace).size(18.0).color(p.text_strong);
        let r = ui.add(egui::Label::new(name).truncate().sense(egui::Sense::click()));
        if r.on_hover_text("Click to rename").clicked() {
            acts.push(Action::BeginRename(rva));
        }
        ui.add_space(4.0);
        let facts = format!("{}  \u{00B7}  {} bytes  \u{00B7}  {} caller{}", md.va(rva), f.size, f.fan_in, if f.fan_in == 1 { "" } else { "s" });
        ui.label(RichText::new(facts).color(p.muted));
        if f.is_lib() {
            let lib = md.lib_name(f).to_string();
            let tip = format!("{}\n\nCompiler or SDK code, probably not what you are looking for (Hide library code on the left).\nClick to open it in the Libraries tab.", super::libs::fn_describe(&md, f, &l.extra.libs, &l.extra.sdk));
            if super::widgets::badge(ui, &lib, p.lib).interact(egui::Sense::click()).on_hover_text(tip).clicked() {
                acts.push(Action::Lib(crate::app::lib_state::LibAct::Select(lib)));
                acts.push(Action::OpenTab(crate::app::tabs::TabKind::Sdk));
            }
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            use super::widgets::Icon;
            let (icon, tip, col) = if bookmarked { (Icon::StarFilled, "Bookmarked: click to remove (Ctrl+D)", Some(p.warn)) } else { (Icon::Star, "Bookmark this function (Ctrl+D)", None) };
            if super::widgets::icon_button_colored(ui, icon, tip, col).clicked() {
                acts.push(Action::ToggleBookmark(rva));
            }
        });
    });
    super::classes::fn_row(ui, &l.extra.classes, rva, acts);
    super::recomp::fn_row(ui, &l.extra.recomp, rva, acts);
    super::libs::fn_header(ui, &md, f, &l.extra.libs, &l.extra.sdk, acts);
    if let Slot::Ready(Some(a)) = &st.annot {
        if !a.note.is_empty() {
            ui.label(RichText::new(format!("Note: {}", a.note)).italics().color(p.hint));
        }
    }
    match st.mode {
        FnMode::Code => st.focus = Pane::Code,
        FnMode::Asm => st.focus = Pane::Asm,
        _ => {}
    }
    // the panes below set these while drawing; a pane that is not shown must not leave a stale preview
    st.link.hover_code_line = None;
    st.link.hover_asm_item = None;
    ui.add_space(2.0);
    mode_bar(ui, st, rva, acts);
    if !st.opts.assumptions.is_empty() && matches!(st.mode, FnMode::Code | FnMode::Split) {
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(p.warn, format!("Assumed  {}", st.opts.assumptions));
            if ui.button("Clear").clicked() {
                st.assumption_input.clear();
                st.opts.assumptions.clear();
                reset_inspection(st);
            }
        });
    }
    if active { super::findbar::show(ui, &mut l.find, st, &md); } else { st.hits = None; }
    ui.add_space(4.0);
    crate::app::link::mode_changed(st);
    body(ui, &md, st, rva, minimap, acts);
    crate::app::link::update(st, &md);
    // the other view moves in the next frame; do not wait for the mouse to bring one
    if st.link.scroll_code.is_some() || st.link.scroll_asm.is_some() || st.scroll_to_line.is_some() { ui.ctx().request_repaint(); }
}

fn inspection_bar(ui: &mut Ui, st: &mut FnState) {
    let before = st.opts.key();
    {
        let stages = [("", "Pseudo-C"), ("ssa", "Initial SSA"), ("calls", "Resolved calls"),
            ("opt1", "First optimization"), ("cookie", "Cookie cleanup"),
            ("narrow1", "Width inference"), ("signature", "Signature"), ("final", "Final SSA")];
        let current = stages.iter().find(|s| s.0 == st.opts.stage).unwrap_or(&stages[0]);
        egui::ComboBox::from_id_salt("ir_stage").width(110.).selected_text(current.1).show_ui(ui, |ui| {
            for (stage, label) in stages {
                ui.selectable_value(&mut st.opts.stage, stage, label);
            }
        });
        if matches!(st.opts.stage, "" | "final") {
            ui.menu_button("Inputs", |ui| {
            ui.strong("Assume integer inputs");
            ui.label("Use parameter positions, e.g. a1=7,a2=0xff");
            ui.horizontal(|ui| {
            let input = ui.add(egui::TextEdit::singleline(&mut st.assumption_input)
                .desired_width(135.0).hint_text("a1=7,a2=0xff"));
            let s = st.assumption_input.trim();
            let valid = !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit() || b"xX=,".contains(&b));
            if ui.add_enabled(valid, egui::Button::new("Apply")).clicked()
                || (valid && input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                st.opts.assumptions = s.to_owned();
                ui.close_menu();
            }
            });
            }).response.on_hover_text("Set temporary argument values for this function");
        } else {
            st.opts.assumptions.clear();
        }
    }
    if before != st.opts.key() { reset_inspection(st); }
}

fn reset_inspection(st: &mut FnState) {
        // Carry the instruction across stage changes, never a stale text index.
        if st.focus == Pane::Code {
            if let Some(doc) = st.decomp.ready() {
                st.inspection_anchor = st.code_sel.caret_line().or(st.sel_line)
                    .and_then(|i| doc.linemap.as_ref()?.lines.get(i)?.primary);
            }
        } else {
            st.inspection_anchor = None;
        }
        st.decomp = Slot::Empty;
        st.decomp_raw = None;
        st.code_sel = Default::default();
        st.sel_line = None;
        st.collapsed.clear();
        st.link = Default::default();
}

fn mode_bar(ui: &mut Ui, st: &mut FnState, rva: u64, acts: &mut Vec<Action>) {
    ui.horizontal_wrapped(|ui| {
        let scale = egui::TextStyle::Button.resolve(ui.style()).size;
        let roomy = ui.available_width() > scale * 52.;
        ui.spacing_mut().item_spacing.x = 5.;
        let modes = [FnMode::Code, FnMode::Asm, FnMode::Split, FnMode::Graph];
        let items = [("Code", "Decompiled code or IR  (1)"), ("Assembly", "Machine instructions  (2)"), ("Split", "Code and instructions together  (3)"), ("Graph", "Control-flow graph  (4, or Space toggles)")];
        let cur = modes.iter().position(|m| *m == st.mode).unwrap_or(0);
        if let Some(i) = super::widgets::segmented(ui, cur, &items) {
            st.mode = modes[i];
        }
        if matches!(st.mode, FnMode::Code | FnMode::Split) {
            inspection_bar(ui, st);
        }
        if roomy {
            if super::widgets::icon_button(ui, super::widgets::Icon::Reload, "Refresh function (F5)").clicked() {
                acts.push(Action::Reload(rva));
            }
        }
            // the options people rarely change sit in one menu, so the bar stays a single quiet row
            let mut ch = false;
            super::widgets::menu_chevron(ui, "Options", |ui| {
                ui.set_min_width(230.0);
                if ui.button("Refresh function   F5").clicked() { acts.push(Action::Reload(rva)); ui.close_menu(); }
                if let Slot::Ready(d) = &st.decomp {
                    if ui.button("Copy code").clicked() { acts.push(Action::Copy(d.text.clone())); ui.close_menu(); }
                }
        if matches!(st.mode, FnMode::Code | FnMode::Asm) {
            let (label, from) = if st.mode == FnMode::Code { ("Show in disassembly", Pane::Code) } else { ("Show in C", Pane::Asm) };
            if ui.button(label).on_hover_text("Switch to the other view at what the selection maps to (Tab)").clicked() {
                acts.push(Action::ShowInOther(from));
            }
        }
        if ui.button("Probe").on_hover_text("Fault discovery: generate many inputs and run them against this function to find out-of-range accesses, null dereferences and hangs (docs/PROBE.md)").clicked() {
            acts.push(Action::OpenProbe(rva));
        }
                ui.separator();
                if matches!(st.mode, FnMode::Code | FnMode::Split) {
                    super::widgets::section(ui, "Decompiler");
                    ch |= ui.checkbox(&mut st.opts.types, "Use inferred struct types").on_hover_text("a1->field_10 instead of *(a1 + 0x10)").changed();
                    ch |= ui.checkbox(&mut st.opts.collapse_inlines, "Collapse inlined copies").on_hover_text("Turn proven inlined copies back into calls").changed();
                    ch |= ui.checkbox(&mut st.opts.gs_cookie, "Show /GS cookie check").on_hover_text("Show the MSVC /GS stack-cookie set-up and __security_check_cookie check (hidden by default)").changed();
                    ui.checkbox(&mut st.show_hints, "Show decompiler notes").on_hover_text("The grey notes (inlined, devirtualised)");
                    ui.add_space(4.0);
                    ui.label(RichText::new("Virtual calls").small());
                    let mut d = st.opts.devirt;
                    ch |= ui.radio_value(&mut d, 0, "Default (local)").changed();
                    ch |= ui.radio_value(&mut d, 1, "Local only (safe)").changed();
                    ch |= ui.radio_value(&mut d, 2, "Whole program (class hierarchy)").changed();
                    st.opts.devirt = d;
                }
                if matches!(st.mode, FnMode::Asm | FnMode::Split) {
                    super::widgets::section(ui, "Disassembly");
                    let mut b = st.bytes_pref.unwrap_or(st.bytes_on);
                    if ui.checkbox(&mut b, "Show instruction bytes").changed() {
                        st.bytes_pref = Some(b);
                    }
                }
                if matches!(st.mode, FnMode::Graph) {
                    ui.label(RichText::new("Drag to pan, scroll to zoom, double-click to fit.").small());
                }
            });
            if ch {
                st.decomp = Slot::Empty;
                let mut sticky = st.opts.clone();
                sticky.assumptions.clear();
                sticky.stage = "";
                acts.push(Action::StickOpts(sticky));   // persist across function navigation
            }
    });
    ui.separator();
}

fn busy(ui: &mut Ui, what: &str, cancel: &mut Slot<impl Sized>) {
    ui.add_space(24.0);
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(what);
        if ui.button("Cancel").clicked() {
            cancel.cancel();
        }
    });
}

fn failed(ui: &mut Ui, e: &crate::rm::RmError, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    ui.add_space(16.0);
    ui.colored_label(p.bad, format!("This did not work: {}", e.message));
    ui.label(RichText::new(format!("Command: {}", e.command)).monospace().size(11.0).color(p.muted));
    if ui.button("Copy details").clicked() {
        acts.push(Action::Copy(e.report()));
    }
}

fn body(ui: &mut Ui, md: &ModuleData, st: &mut FnState, rva: u64, minimap: bool, acts: &mut Vec<Action>) {
    match st.mode {
        FnMode::Code => code_pane(ui, md, st, rva, acts),
        FnMode::Asm => asm_pane(ui, md, st, rva, acts),
        FnMode::Graph => match &st.disasm {
            Slot::Ready(d) => {
                let d = d.clone();
                cfg::show(ui, md, &d, st, rva, minimap)
            }
            Slot::Failed(e) => failed(ui, &e.clone(), acts),
            _ => busy(ui, "Reading instructions...", &mut st.disasm),
        },
        FnMode::Split => {
            // Each pane gets its own id namespace so the two ScrollAreas (and their inner
            // widgets) never collide -- otherwise egui draws "first/second use of ID" banners.
            let area = ui.available_rect_before_wrap();
            ui.painter().vline(area.center().x, area.y_range(), egui::Stroke::new(1., pal(ui.ctx()).border));
            ui.columns(2, |c| {
                c[0].push_id("split-code", |ui| code_pane(ui, md, st, rva, acts));
                c[1].push_id("split-asm", |ui| asm_pane(ui, md, st, rva, acts));
            });
        }
    }
}

fn code_pane(ui: &mut Ui, md: &ModuleData, st: &mut FnState, rva: u64, acts: &mut Vec<Action>) {
    match &st.decomp {
        Slot::Ready(d) => {
            let (d, area) = (d.clone(), ui.available_rect_before_wrap());
            code::show(ui, md, &d, st, rva, acts);
            if d.preview {   // over the code, in the corner: nothing moves when it goes
                let p = pal(ui.ctx());
                let g = ui.painter().layout_no_wrap("First version. Still reading the functions it calls\u{2026}".into(), egui::FontId::proportional(12.0), p.muted);
                let r = egui::Align2::RIGHT_BOTTOM.anchor_size(area.right_bottom() + egui::vec2(-22.0, -12.0), g.size() + egui::vec2(16.0, 8.0));
                ui.painter().rect_filled(r, 6.0, p.bg);
                ui.painter().rect_stroke(r, 6.0, egui::Stroke::new(1.0, p.border), egui::StrokeKind::Inside);
                ui.painter().galley(r.min + egui::vec2(8.0, 4.0), g, p.muted);
            }
        }
        Slot::Failed(e) => failed(ui, &e.clone(), acts),
        _ => busy(ui, "Decompiling...", &mut st.decomp),
    }
}

fn asm_pane(ui: &mut Ui, md: &ModuleData, st: &mut FnState, rva: u64, acts: &mut Vec<Action>) {
    if !ui.input(|i| i.pointer.any_down()) { crate::app::nearby::take(st); }
    match &st.disasm {
        Slot::Ready(d) => {
            let d = d.clone();
            let dec = st.decomp.ready().cloned();
            asm::show(ui, md, &d, dec.as_deref(), st, rva, acts)
        }
        Slot::Failed(e) => failed(ui, &e.clone(), acts),
        _ => busy(ui, "Reading instructions...", &mut st.disasm),
    }
}
