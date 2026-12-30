//! Layout (fields by offset) and Hierarchy (bases above, derived below) of a class.
use crate::app::action::Action;
use crate::app::class_state::ClassAct;
use crate::app::core::Loaded;
use crate::app::slot::Slot;
use crate::model::classes::detail::TreeNode;
use crate::model::classes::ClassDetail;
use crate::ui::theme::pal;
use egui::{RichText, Ui};

pub fn layout(ui: &mut Ui, l: &mut Loaded, d: &ClassDetail, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let md = l.md.clone();
    match l.extra.classes.layouts.get(&d.name) {
        Some(Slot::Ready(rows)) => {
            let rows = rows.clone();
            if rows.is_empty() {
                ui.label(RichText::new("No field accesses found in the members (they may be too small, or none is known yet).").color(p.muted));
                return;
            }
            ui.label(RichText::new("Fields the members read and write, by offset (from the machine code; names and types need `types`). Click a name to open that function.").color(p.muted).size(11.5));
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                egui::Grid::new("layout").striped(true).num_columns(5).show(ui, |ui| {
                    for h in ["Offset", "Size", "Reads", "Writes", "Accessed by"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for r in rows.iter() {
                        ui.label(RichText::new(format!("+0x{:X}", r.offset)).monospace().color(p.addr));
                        ui.label(r.size.to_string());
                        ui.label(r.reads.to_string());
                        ui.label(r.writes.to_string());
                        ui.horizontal_wrapped(|ui| {
                            for (f, kinds, owner) in r.accessors.iter().take(8) {
                                let n = md.name_of(*f);
                                let short = n.rsplit("::").next().unwrap_or(&n).to_string();
                                let tip = if owner != &d.name { format!("{n} ({kinds}) - from base class {owner}") } else { format!("{n} ({kinds})") };
                                if ui.link(RichText::new(format!("{short} ({kinds})")).monospace().size(12.0)).on_hover_text(tip).clicked() {
                                    acts.push(Action::Goto(*f));
                                }
                            }
                            if r.accessors.len() > 8 {
                                ui.label(RichText::new(format!("+{}", r.accessors.len() - 8)).color(p.muted));
                            }
                        });
                        ui.end_row();
                    }
                });
            });
        }
        Some(Slot::Loading { .. }) => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Reading the members' machine code...");
            });
        }
        Some(Slot::Failed(e)) => {
            ui.colored_label(p.bad, &e.message);
        }
        _ => {
            acts.push(Action::Class(ClassAct::Layout(d.name.clone())));
        }
    }
}

pub fn tree(ui: &mut Ui, d: &ClassDetail, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        let mut pad = 0.0;
        for a in d.ancestors.iter().rev() {
            ui.horizontal(|ui| {
                ui.add_space(pad);
                if ui.link(RichText::new(a).monospace()).clicked() {
                    acts.push(Action::Class(ClassAct::Open(a.clone())));
                }
            });
            pad += 14.0;
        }
        ui.horizontal(|ui| {
            ui.add_space(pad);
            ui.label(RichText::new(&d.name).monospace().strong().color(p.accent));
        });
        if let Some(t) = &d.tree {
            let mut budget = 400;
            for c in &t.derived {
                node(ui, c, pad + 14.0, &mut budget, acts);
            }
        }
        if d.bases.len() > 1 {
            ui.label(RichText::new(format!("Also derives from: {}", d.bases[1..].join(", "))).color(p.muted));
        }
    });
}

fn node(ui: &mut Ui, n: &TreeNode, pad: f32, budget: &mut i32, acts: &mut Vec<Action>) {
    if *budget <= 0 {
        return;
    }
    *budget -= 1;
    ui.horizontal(|ui| {
        ui.add_space(pad);
        if ui.link(RichText::new(&n.name).monospace()).clicked() {
            acts.push(Action::Class(ClassAct::Open(n.name.clone())));
        }
    });
    for c in &n.derived {
        node(ui, c, pad + 14.0, budget, acts);
    }
}
