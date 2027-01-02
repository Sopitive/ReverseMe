//! The Search tab: bytes / immediate value / text in strings (model/search.rs), results as a table that jumps.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::extra::SearchState;
use crate::app::slot::Slot;
use crate::model::search::Mode;
use crate::model::ModuleData;
use egui::{RichText, Ui};

pub fn show(ui: &mut Ui, s: &mut SearchState, md: &ModuleData, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        for m in Mode::ALL {
            if ui.selectable_label(s.mode == m, m.label()).clicked() { s.mode = m; s.focus = true; }
        }
    });
    let mut go = false;
    ui.horizontal(|ui| {
        let r = ui.add(egui::TextEdit::singleline(&mut s.text).desired_width(ui.available_width() - 90.0).font(egui::TextStyle::Monospace).hint_text(s.mode.hint()));
        if s.focus { r.request_focus(); s.focus = false; }
        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { go = true; }
        if ui.button("Search").clicked() { go = true; }
    });
    if go { acts.push(Action::RunSearch); }
    match &s.hits {
        Slot::Empty => { ui.label(RichText::new("Alt+B bytes, Alt+I an immediate value, Alt+T text in strings. Enter searches; click an address to go there.").color(p.muted)); }
        Slot::Loading { .. } => { ui.spinner(); }
        Slot::Failed(e) => { ui.colored_label(p.bad, e.report()); }
        Slot::Ready(hits) => {
            ui.label(RichText::new(if hits.is_empty() { "No hits.".to_string() } else { format!("{} hit(s)", hits.len()) }).color(p.muted));
            if ui.input(|i| i.key_pressed(egui::Key::ArrowDown)) { s.sel = (s.sel + 1).min(hits.len().saturating_sub(1)); }
            if ui.input(|i| i.key_pressed(egui::Key::ArrowUp)) { s.sel = s.sel.saturating_sub(1); }
            let mut jump = None;
            egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 18.0, hits.len(), |ui, range| {
                egui::Grid::new("search-hits").num_columns(4).striped(true).min_col_width(40.0).show(ui, |ui| {
                    for i in range {
                        let h = &hits[i];
                        let sel = i == s.sel;
                        let place = if !h.place.is_empty() && !h.place.starts_with('.') { h.place.clone() } else { md.containing(h.at).map(|f| f.name.clone()).unwrap_or_else(|| h.place.clone()) };
                        let addr = ui.selectable_label(sel, RichText::new(md.va(h.at)).monospace().color(ui.visuals().hyperlink_color)).on_hover_cursor(egui::CursorIcon::PointingHand);
                        if addr.clicked() { jump = Some(h.at); }
                        let cells = [addr,
                                     ui.selectable_label(sel, RichText::new(place).monospace()),
                                     ui.selectable_label(sel, RichText::new(&h.text).monospace())];
                        for c in cells {
                            if c.clicked() { s.sel = i; }
                            if c.double_clicked() { jump = Some(h.at); }
                        }
                        if s.ran == Mode::Strings && ui.link("Xrefs").on_hover_text("List every place that uses this text").clicked() {
                            s.sel = i;
                            acts.push(Action::ShowXrefs(crate::model::xrefs::XrefQuery::Addr(h.at, h.text.chars().take(60).collect())));
                        }
                        ui.end_row();
                    }
                });
            });
            if ui.input(|i| i.key_pressed(egui::Key::Enter)) && !go { jump = jump.or(hits.get(s.sel).map(|h| h.at)); }
            if let Some(a) = jump { acts.push(Action::GotoAddr(a)); }
        }
    }
}
