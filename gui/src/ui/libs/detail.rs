//! Right: the selected library's header, toolbar, member table and evidence panel.
use super::{evidence, table, toolbar};
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::slot::Slot;
use crate::model::libs::LibStat;
use crate::ui::sdk::lib_color;
use crate::ui::theme::pal;
use egui::{RichText, Ui};

pub fn show(ui: &mut Ui, l: &mut Loaded, stats: &[LibStat], store: &str, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let Some(sel) = l.extra.libs.selected.clone() else {
        ui.label(RichText::new("Pick a library on the left.").color(p.muted));
        return;
    };
    let Some(st) = stats.iter().find(|s| s.name == sel) else {
        ui.label(RichText::new(format!("{sel} has no functions in this module.")).color(p.muted));
        return;
    };
    ui.horizontal_wrapped(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
        ui.painter().rect_filled(r, 3.0, lib_color(st.lib, p.dark));
        ui.label(RichText::new(&sel).heading());
        let v = l.extra.libs.versions.get(&sel).filter(|v| !v.is_empty()).cloned().unwrap_or_else(|| st.version.clone());
        if !v.is_empty() {
            ui.label(RichText::new(format!("version {v}")).strong());
        }
        ui.label(RichText::new(format!("{}  {}  {} functions, {} KB, {} named ({:.0}%), {} run(s) of address space, {:.1}% of the code", st.kind, st.verdict, st.funcs, st.bytes / 1024, st.named, st.pct_named(), st.stretches, st.pct_code)).color(p.muted));
    });
    if let Some(Slot::Failed(e)) = l.extra.libs.members.get(&sel) {
        ui.colored_label(p.bad, format!("Could not list the functions: {}", e.message));
        return;
    }
    toolbar::show(ui, l, &sel, store, acts);
    ui.separator();
    let focus = l.extra.libs.focus;
    if focus.is_some() {
        egui::TopBottomPanel::bottom("lib_evidence").resizable(true).default_height(210.0).height_range(120.0..=460.0).show_inside(ui, |ui| evidence::show(ui, l, &sel, acts));
    }
    egui::CentralPanel::default().show_inside(ui, |ui| {
        // nine columns: scroll sideways in a narrow window instead of running off the pane
        egui::ScrollArea::horizontal().id_salt("lib_members_x").auto_shrink([false, false]).show(ui, |ui| table::show(ui, l, &sel, acts));
    });
}
