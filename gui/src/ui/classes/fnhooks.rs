//! Small pieces other views embed: the class row of a function tab, the Info panel section, the function-list chips and column.
use super::conf_text;
use crate::app::action::Action;
use crate::app::class_state::{ClassAct, ClassesState};
use crate::app::core::Loaded;
use crate::app::slot::Slot;
use crate::model::ModuleData;
use crate::ui::theme::pal;
use egui::{RichText, Ui};

/// "Class: c_foo (constructor)  [Assign to class...]" under the function's name.
pub fn fn_row(ui: &mut Ui, cs: &ClassesState, rva: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    if cs.index.is_empty() {
        acts.push(Action::Class(ClassAct::LoadIndex));
    }
    let Slot::Ready(ix) = &cs.index else {
        if cs.index.is_loading() {
            let _ = p;
        }
        return;
    };
    if ix.class_of(rva).is_none() {
        return; // no class known: no row (A, the side panel and Edit > Assign to class... assign one)
    }
    ui.horizontal(|ui| match ix.class_of(rva) {
        Some((c, f)) => {
            ui.label(RichText::new("Class:").color(p.muted));
            if ui.link(RichText::new(&c.name).monospace().strong()).on_hover_text("Open the class").clicked() {
                acts.push(Action::Class(ClassAct::Open(c.name.clone())));
            }
            let role = if f.slot >= 0 { format!("{} slot {}", f.role, f.slot) } else { f.role.clone() };
            ui.label(RichText::new(format!("({role}, {})", conf_text(&f.conf, f.user, &f.source))).color(p.muted));
            if ui.small_button("Change...").on_hover_text("Assign this function to another class or role (A)").clicked() {
                acts.push(Action::Class(ClassAct::BeginAssign(vec![rva])));
            }
            if ui.small_button("Unassign").on_hover_text("This function is not a member of the class").clicked() {
                acts.push(Action::Class(ClassAct::Unassign(vec![rva], Some(c.name.clone()))));
            }
        }
        None => {
            // no class known: nothing to show here (A, the side panel and Edit > Assign to class... assign one)
        }
    });
}

/// The Info panel: the class of the function, and a collapsible list of the class's other methods.
pub fn info_section(ui: &mut Ui, cs: &mut ClassesState, md: &ModuleData, rva: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let Slot::Ready(ix) = &cs.index else {
        if cs.index.is_empty() {
            acts.push(Action::Class(ClassAct::LoadIndex));
        }
        return;
    };
    ui.separator();
    let Some((c, f)) = ix.class_of(rva) else {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Class: none known").color(p.muted));
            if ui.button("Assign to class... (A)").clicked() {
                acts.push(Action::Class(ClassAct::BeginAssign(vec![rva])));
            }
        });
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Class").strong());
        if ui.link(RichText::new(&c.name).monospace()).clicked() {
            acts.push(Action::Class(ClassAct::Open(c.name.clone())));
        }
    });
    let role = if f.slot >= 0 { format!("{} (virtual slot {})", f.role, f.slot) } else { f.role.clone() };
    ui.label(RichText::new(format!("{role}, from {}", conf_text(&f.conf, f.user, &f.source))).color(p.muted));
    ui.horizontal(|ui| {
        if ui.button("Assign to class... (A)").clicked() {
            acts.push(Action::Class(ClassAct::BeginAssign(vec![rva])));
        }
        if ui.button("Go to constructor").clicked() {
            acts.push(Action::Class(ClassAct::GotoCtor(c.name.clone())));
        }
    });
    egui::CollapsingHeader::new(format!("Methods of this class ({})", c.members)).id_salt("class_mini_list").default_open(false).show(ui, |ui| match cs.details.get(&c.name) {
        Some(Slot::Ready(d)) => {
            for m in d.methods.iter().take(60) {
                ui.horizontal(|ui| {
                    let t = RichText::new(&m.name).monospace().size(12.0);
                    let t = if m.rva == rva { t.strong().color(p.accent) } else { t };
                    if ui.link(t).on_hover_text(format!("{} {}", m.role, md.va(m.rva))).clicked() {
                        acts.push(Action::Goto(m.rva));
                    }
                    ui.label(RichText::new(&m.role).size(10.5).color(p.muted));
                });
            }
            if d.methods.len() > 60 {
                ui.label(RichText::new(format!("+{} more in the Classes tab", d.methods.len() - 60)).color(p.muted));
            }
        }
        Some(Slot::Loading { .. }) => {
            ui.spinner();
        }
        _ => {
            acts.push(Action::Class(ClassAct::Prefetch(c.name.clone())));
        }
    });
    let _ = &cs.mini_open;
}

/// Chips for the function list: only functions with / without a class, and grouping by class.
pub fn chips(ui: &mut Ui, cs: &mut ClassesState, changed: &mut bool, acts: &mut Vec<Action>) {
    if !matches!(cs.index, Slot::Ready(_)) {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        let chip = |ui: &mut Ui, on: bool, t: &str, tip: &str| crate::ui::widgets::chip(ui, on, t, None).on_hover_text(tip).clicked();
        if chip(ui, cs.list_in_class == 1, "In a class", "Only functions that belong to a class") {
            cs.list_in_class = if cs.list_in_class == 1 { 0 } else { 1 };
            *changed = true;
        }
        if chip(ui, cs.list_in_class == 2, "No class", "Only functions that belong to no class yet") {
            cs.list_in_class = if cs.list_in_class == 2 { 0 } else { 2 };
            *changed = true;
        }
        if chip(ui, cs.group_by_class, "Group by class", "Sort the list by class, then address") {
            cs.group_by_class = !cs.group_by_class;
            *changed = true;
        }
        if !cs.multi.is_empty() {
            if ui.button(format!("Assign {} selected...", cs.multi.len())).on_hover_text("Ctrl+click or Shift+click functions to select several").clicked() {
                acts.push(Action::Class(ClassAct::BeginAssign(cs.multi.iter().copied().collect())));
            }
            if ui.small_button("clear").clicked() {
                acts.push(Action::Class(ClassAct::ClearSelection));
            }
        }
    });
}

/// Applied after the list is filtered and sorted: the class chips and the grouping.
pub fn post_filter(l: &mut Loaded) {
    let cs = &l.extra.classes;
    let Slot::Ready(ix) = &cs.index else { return };
    if cs.list_in_class == 0 && !cs.group_by_class {
        return;
    }
    let ix = ix.clone();
    let (want, group) = (cs.list_in_class, cs.group_by_class);
    let md = l.md.clone();
    l.list.visible.retain(|&i| {
        let has = ix.fns.contains_key(&md.funcs[i as usize].rva);
        match want {
            1 => has,
            2 => !has,
            _ => true,
        }
    });
    if group {
        l.list.visible.sort_by_key(|&i| {
            let r = md.funcs[i as usize].rva;
            let name = ix.class_of(r).map(|(c, _)| c.name.to_lowercase());
            // functions without a class last; symbol-led (mangled) class names after the readable ones
            (name.is_none(), name.as_deref().and_then(|n| n.chars().next()).map(|ch| !ch.is_alphabetic() && ch != '_').unwrap_or(true), name.unwrap_or_default(), r)
        });
    }
}

/// The class label drawn at the right of a function-list row (short, `Class` or `Class (ctor)`).
pub fn row_tag(cs: &ClassesState, rva: u64) -> Option<(String, bool)> {
    let Slot::Ready(ix) = &cs.index else { return None };
    let (c, f) = ix.class_of(rva)?;
    let n: String = if c.name.chars().count() > 22 { c.name.chars().take(21).collect::<String>() + "~" } else { c.name.clone() };
    let tag = match f.role.as_str() {
        "ctor" => format!("{n} (ctor)"),
        "dtor" | "deleting-dtor" => format!("{n} (dtor)"),
        _ => n,
    };
    Some((tag, f.user))
}
