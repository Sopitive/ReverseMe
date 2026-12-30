//! The selected class: header, "Go to constructor / destructor", and the Methods / Layout / Hierarchy views.
use super::conf_text;
use super::{hier, methods};
use crate::app::action::Action;
use crate::app::class_state::{ClassAct, DetailTab};
use crate::app::core::Loaded;
use crate::app::slot::Slot;
use crate::ui::theme::pal;
use egui::{RichText, Ui};

pub fn show(ui: &mut Ui, l: &mut Loaded, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let Some(name) = l.extra.classes.selected.clone() else {
        ui.add_space(30.0);
        ui.label(RichText::new("Pick a class on the left. You will see its constructor, its methods in vtable order, which fields they touch, and its place in the hierarchy.").color(p.muted));
        ui.label(RichText::new("A function that belongs to no class yet? Select it in the function list and press A (Assign to class).").color(p.muted));
        return;
    };
    let md = l.md.clone();
    let d = match l.extra.classes.details.get(&name) {
        Some(Slot::Ready(d)) => d.clone(),
        Some(Slot::Failed(e)) => {
            ui.colored_label(p.bad, format!("Could not read {name}: {}", e.message));
            if ui.button("Try again").clicked() {
                l.extra.classes.details.remove(&name);
            }
            return;
        }
        Some(Slot::Loading { .. }) => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Loading {name}..."));
            });
            return;
        }
        _ => {
            acts.push(Action::Class(ClassAct::Prefetch(name)));
            return;
        }
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(&d.name).heading().monospace());
        ui.label(RichText::new(format!("[{}]", conf_text(&d.conf, d.user, &d.source))).color(p.muted));
    });
    ui.horizontal_wrapped(|ui| {
        if !d.bases.is_empty() {
            ui.label("derives from");
            for b in &d.bases {
                if ui.link(RichText::new(b).monospace()).clicked() {
                    acts.push(Action::Class(ClassAct::Open(b.clone())));
                }
            }
        }
        if let Some(v) = d.vtables.first() {
            ui.label(RichText::new(format!("vtable {}", md.va(*v))).color(p.muted));
            if ui.small_button("go").on_hover_text("Open the vtable bytes").clicked() {
                acts.push(Action::GotoAddr(*v));
            }
        }
        if d.size > 0 {
            ui.label(RichText::new(format!("size {}", crate::util::hex(d.size))).color(p.muted));
        }
    });
    if !d.derived.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("{} derived:", d.derived.len())).color(p.muted));
            for x in d.derived.iter().take(12) {
                if ui.link(RichText::new(x).monospace().size(12.0)).clicked() {
                    acts.push(Action::Class(ClassAct::Open(x.clone())));
                }
            }
            if d.derived.len() > 12 {
                ui.label(RichText::new(format!("+{} more (Hierarchy)", d.derived.len() - 12)).color(p.muted));
            }
        });
    }
    ui.horizontal_wrapped(|ui| {
        let nc = d.ctor_candidates().len();
        let nd = d.dtor_candidates().len();
        if ui.add_enabled(true, egui::Button::new("Go to constructor")).on_hover_text(if nc == 0 { "None found - the class may be built inline. Assign one by hand.".to_string() } else { format!("{nc} candidate(s)") }).clicked() {
            acts.push(Action::Class(ClassAct::GotoCtor(name.clone())));
        }
        if ui.button("Go to destructor").on_hover_text(if nd == 0 { "None found".to_string() } else { format!("{nd} candidate(s)") }).clicked() {
            acts.push(Action::Class(ClassAct::GotoDtor(name.clone())));
        }
        if let Some(cur) = l.current {
            if ui.button("Add current function...").on_hover_text("Make the function you are looking at a member of this class").clicked() {
                acts.push(Action::Class(ClassAct::BeginAssign(vec![cur])));
            }
        }
        if ui.button("Copy class name").clicked() {
            acts.push(Action::Copy(d.name.clone()));
        }
    });
    ui.separator();
    ui.horizontal(|ui| {
        let t = &mut l.extra.classes.tab;
        ui.selectable_value(t, DetailTab::Methods, format!("Methods ({})", d.methods.len()));
        ui.selectable_value(t, DetailTab::Layout, "Layout");
        ui.selectable_value(t, DetailTab::Hierarchy, "Hierarchy");
    });
    match l.extra.classes.tab {
        DetailTab::Methods => methods::show(ui, l, &d, acts),
        DetailTab::Layout => hier::layout(ui, l, &d, acts),
        DetailTab::Hierarchy => hier::tree(ui, &d, acts),
    }
}
