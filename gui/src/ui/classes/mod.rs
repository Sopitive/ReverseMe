//! The Classes tab, the class context shown beside a function, the assign dialog and the function-list class column.
mod detail;
mod dialogs;
mod fnhooks;
mod hier;
mod list;
mod methods;

pub use dialogs::dialogs;
pub use fnhooks::{chips, fn_row, info_section, post_filter, row_tag};

use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::slot::Slot;
use egui::{RichText, Ui};

/// The whole Classes tab: the class list on the left, the selected class on the right.
pub fn show(ui: &mut Ui, l: &mut Loaded, acts: &mut Vec<Action>) {
    let p = super::theme::pal(ui.ctx());
    if l.extra.classes.index.is_empty() {
        acts.push(Action::Class(crate::app::class_state::ClassAct::LoadIndex));
    }
    match &l.extra.classes.index {
        Slot::Loading { since, .. } => {
            ui.add_space(30.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Finding classes... {}s (the first time on a program this scans its constructors; later it is instant)", since.elapsed().as_secs()));
            });
            return;
        }
        Slot::Failed(e) => {
            ui.colored_label(p.bad, format!("Could not list the classes: {}", e.message));
            if ui.button("Try again").clicked() {
                acts.push(Action::Class(crate::app::class_state::ClassAct::Reload));
            }
            return;
        }
        Slot::Empty => return,
        Slot::Ready(_) => {}
    }
    let w = (ui.available_width() * 0.40).clamp(300.0, 560.0);
    egui::SidePanel::left("class_list").resizable(true).default_width(w).width_range(240.0..=700.0).show_inside(ui, |ui| list::show(ui, l, acts));
    egui::CentralPanel::default().show_inside(ui, |ui| detail::show(ui, l, acts));
}

pub(super) fn chip(ui: &mut Ui, on: bool, text: &str, tip: &str) -> bool {
    ui.selectable_label(on, RichText::new(text).size(12.0)).on_hover_text(tip).clicked()
}

/// "high" -> a short coloured tag for confidence.
pub(super) fn conf_text(c: &str, user: bool, source: &str) -> String {
    if user {
        "yours".to_string()
    } else if c.is_empty() {
        source.to_string()
    } else {
        format!("{source}/{c}")
    }
}
