//! Bookmarks tab.
use super::theme::pal;
use crate::app::action::Action;
use crate::settings::Settings;
use egui::{RichText, Ui};

pub fn show(ui: &mut Ui, s: &mut Settings, module: &str, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    ui.label(RichText::new("Bookmarks").heading());
    ui.label(RichText::new("Press Ctrl+D on any function to remember it here.").color(p.muted));
    ui.separator();
    let mut remove = None;
    let mut any = false;
    for (i, b) in s.bookmarks.iter().enumerate().filter(|(_, b)| b.module == module) {
        any = true;
        ui.horizontal(|ui| {
            if ui.link(RichText::new(&b.label).monospace()).clicked() {
                acts.push(Action::Goto(b.rva));
            }
            ui.label(RichText::new(crate::util::hex(b.rva)).color(p.addr));
            if ui.small_button("remove").clicked() {
                remove = Some(i);
            }
        });
    }
    if !any {
        ui.label("No bookmarks in this file yet.");
    }
    if let Some(i) = remove {
        s.bookmarks.remove(i);
        acts.push(Action::SaveSettings);
    }
}
