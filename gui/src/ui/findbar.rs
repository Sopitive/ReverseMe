//! The Ctrl+F bar over a function's text: box, count, previous / next, options.
use super::theme::pal;
use super::widgets::{icon_button, Icon};
use crate::app::core::{FnMode, FnState, Pane};
use crate::app::find::{self, FindBar};
use crate::model::{findtext, ModuleData};
use egui::{Key, Modifiers, RichText, Ui};

pub fn show(ui: &mut Ui, bar: &mut FindBar, st: &mut FnState, md: &ModuleData) {
    find::refresh(bar, st, md);
    if !bar.open || st.mode == FnMode::Graph { return; }
    let p = pal(ui.ctx());
    let id = egui::Id::new("find-in-function");
    let mut go: Option<bool> = None;
    let mut typed = false;
    let had = ui.memory(|m| m.has_focus(id));
    if had && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) { close(ui, bar, st); return; }
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let w = (ui.available_width() * 0.4).clamp(120.0, 320.0);
        let r = ui.add(egui::TextEdit::singleline(&mut bar.q.text).id(id).desired_width(w).margin(egui::Margin::symmetric(8, 5)).hint_text("Find in this function"));
        if std::mem::take(&mut bar.focus) {
            r.request_focus();
            let mut s = egui::TextEdit::load_state(ui.ctx(), id).unwrap_or_default();   // typing replaces the old text
            s.cursor.set_char_range(Some(egui::text::CCursorRange::two(egui::text::CCursor::new(0), egui::text::CCursor::new(bar.q.text.chars().count()))));
            s.store(ui.ctx(), id);
        }
        typed = r.changed();
        if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) { go = Some(ui.input(|i| i.modifiers.shift)); r.request_focus(); }
        if icon_button(ui, Icon::ArrowUp, "Previous (Shift+Enter, Shift+F3)").clicked() { go = Some(true); }
        if icon_button(ui, Icon::ArrowDown, "Next (Enter, F3)").clicked() { go = Some(false); }
        let before = bar.q.clone();
        ui.toggle_value(&mut bar.q.case, "Aa").on_hover_text("Match upper and lower case");
        ui.toggle_value(&mut bar.q.word, "Word").on_hover_text("Whole words only: v1 does not find v10");
        typed |= before != bar.q;
        find::refresh(bar, st, md);
        if let Some(h) = st.hits.clone() {
            let name = |x: Pane| if x == Pane::Code { "code" } else { "assembly" };
            let here = st.focus;
            let there = if here == Pane::Code { Pane::Asm } else { Pane::Code };
            let sel = if here == Pane::Code { st.code_sel.range() } else { st.asm_sel.range() };
            let n = h.of(here).len();
            let text = match (n, findtext::current(h.of(here), sel)) { (0, _) => "Not found".to_string(), (n, Some(k)) => format!("{k} of {n}"), (n, None) => format!("{n} found") };
            ui.label(RichText::new(if st.mode == FnMode::Split || n == 0 { format!("{text} in {}", name(here)) } else { text }).color(if n == 0 { p.warn } else { p.muted }));
            let m = h.of(there).len();
            if m > 0 && (st.mode == FnMode::Split || n == 0) && ui.link(format!("{m} in {}", name(there))).on_hover_text("Go to them").clicked() {
                if st.mode != FnMode::Split { st.mode = if there == Pane::Code { FnMode::Code } else { FnMode::Asm }; }
                st.focus = there;
                go = Some(false);
            }
        }
        if icon_button(ui, Icon::Close, "Close (Esc)").clicked() { bar.open = false; }
    });
    if let Some(back) = go { find::step(st, md, back, false); } else if typed { find::step(st, md, false, true); }
    if !bar.open { close(ui, bar, st); }
}

fn close(ui: &Ui, bar: &mut FindBar, st: &mut FnState) {
    bar.open = false;
    st.hits = None;
    ui.memory_mut(|m| m.surrender_focus(egui::Id::new("find-in-function")));
    ui.ctx().request_repaint();
}
