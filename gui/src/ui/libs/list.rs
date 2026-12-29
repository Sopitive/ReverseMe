//! Left: one row per detected library.
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::lib_state::LibAct;
use crate::model::libs::LibStat;
use crate::ui::sdk::lib_color;
use crate::ui::theme::pal;
use egui::{RichText, Ui};
use egui_extras::{Column, TableBuilder};

pub fn show(ui: &mut Ui, l: &mut Loaded, stats: &[LibStat], acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    ui.label(RichText::new(format!("{} libraries. Click one to list its functions. % code is its share of the program's code; runs are the separate stretches of address space it occupies.", stats.len())).color(p.muted).size(11.5));
    let rh = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
    let sel = l.extra.libs.selected.clone();
    let tb = TableBuilder::new(ui)
        .striped(true)
        .sense(egui::Sense::click())
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(150.0).at_least(110.0).clip(true))
        .column(Column::initial(100.0).at_least(60.0).clip(true))
        .column(Column::initial(70.0).at_least(50.0))
        .column(Column::initial(60.0).at_least(40.0))
        .column(Column::initial(60.0).at_least(40.0))
        .column(Column::initial(60.0).at_least(40.0))
        .column(Column::remainder().at_least(40.0));
    tb.header(rh, |mut h| {
        for t in ["Library", "Version", "Functions", "KB", "% named", "% code", "Runs"] {
            h.col(|ui| {
                ui.label(RichText::new(t).strong());
            });
        }
    })
    .body(|body| {
        body.rows(rh, stats.len(), |mut row| {
            let s = &stats[row.index()];
            row.set_selected(sel.as_deref() == Some(s.name.as_str()));
            row.col(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                ui.painter().rect_filled(r, 2.0, lib_color(s.lib, p.dark));
                ui.label(RichText::new(&s.name).strong());
            });
            row.col(|ui| {
                // `s.version` is already "1.1.1c (probable)" / "unknown" from `sdk detect` - never
                // a guess dressed up as certain, and never falls back to `kind` (havok/fmod have
                // no public source and are honestly "unknown", not silently blank).
                let v = if s.version.is_empty() { "unknown".to_string() } else { s.version.clone() };
                let muted = v == "unknown";
                let lbl = ui.label(RichText::new(v).color(if muted { p.muted.gamma_multiply(0.7) } else { p.muted }).size(11.5));
                if !s.version_evidence.is_empty() {
                    lbl.on_hover_text(&s.version_evidence);
                }
            });
            row.col(|ui| {
                ui.label(s.funcs.to_string());
            });
            row.col(|ui| {
                ui.label((s.bytes / 1024).to_string());
            });
            row.col(|ui| {
                ui.label(format!("{:.0}%", s.pct_named()));
            });
            row.col(|ui| {
                ui.label(format!("{:.1}%", s.pct_code));
            });
            row.col(|ui| {
                ui.label(s.stretches.to_string());
            });
            let r = row.response();
            if r.clicked() {
                acts.push(Action::Lib(LibAct::Select(s.name.clone())));
            }
            r.context_menu(|ui| {
                if ui.button("Propose names").clicked() {
                    acts.push(Action::Lib(LibAct::Select(s.name.clone())));
                    acts.push(Action::Lib(LibAct::Propose(s.name.clone())));
                    ui.close_menu();
                }
                if ui.button("Show in the function list").clicked() {
                    acts.push(Action::Lib(LibAct::FilterList(s.name.clone())));
                    ui.close_menu();
                }
            });
        });
    });
}
