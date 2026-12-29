//! The Methods table of a class: sortable, filterable; double-click opens the function.
use super::conf_text;
use crate::app::action::Action;
use crate::app::class_state::ClassAct;
use crate::app::core::Loaded;
use crate::model::classes::{ClassDetail, MethodSort};
use crate::ui::theme::pal;
use egui::{RichText, Ui};
use egui_extras::{Column, TableBuilder};

pub fn show(ui: &mut Ui, l: &mut Loaded, d: &ClassDetail, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let md = l.md.clone();
    let cs = &mut l.extra.classes;
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut cs.method_filter).hint_text("Filter methods...").desired_width(200.0));
        let cur = cs.method_role.clone().unwrap_or_else(|| "all roles".into());
        egui::ComboBox::from_id_salt("method_role").selected_text(cur).show_ui(ui, |ui| {
            if ui.selectable_label(cs.method_role.is_none(), "all roles").clicked() {
                cs.method_role = None;
            }
            for r in ["ctor", "dtor", "deleting-dtor", "virtual", "method", "thunk", "static", "operator"] {
                if ui.selectable_label(cs.method_role.as_deref() == Some(r), r).clicked() {
                    cs.method_role = Some(r.into());
                }
            }
        });
    });
    let view = d.visible_methods(&cs.method_filter, cs.method_role.as_deref(), cs.method_sort, cs.method_desc);
    ui.label(RichText::new(format!("{} of {} members. Virtual slots are in vtable order; `override` means the base class has the slot too.", view.len(), d.methods.len())).color(p.muted).size(11.5));
    let rh = ui.text_style_height(&egui::TextStyle::Body) + 5.0;
    let mut sort = cs.method_sort;
    let mut desc = cs.method_desc;
    let (mut open, mut unassign, mut assign): (Option<u64>, Option<u64>, Option<u64>) = (None, None, None);
    let mut sel = cs.method_sel;
    // a narrow pane drops the Slot and Size columns (the role then carries the slot) so Source stays visible
    let wide = ui.available_width() >= 640.0;
    let cols: Vec<(&str, MethodSort)> = if wide {
        vec![("Name", MethodSort::Name), ("Address", MethodSort::Address), ("Role", MethodSort::Role), ("Slot", MethodSort::Slot), ("Size", MethodSort::Size), ("Source", MethodSort::Source)]
    } else {
        vec![("Name", MethodSort::Name), ("Address", MethodSort::Address), ("Role", MethodSort::Role), ("Source", MethodSort::Source)]
    };
    let mut tb = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click()).cell_layout(egui::Layout::left_to_right(egui::Align::Center));
    for (i, (t, _)) in cols.iter().enumerate() {
        tb = tb.column(match (*t, i) {
            ("Name", _) => Column::remainder().at_least(110.0).clip(true),
            ("Address", _) => Column::auto().at_least(92.0),
            ("Role", _) => Column::auto().at_least(if wide { 96.0 } else { 120.0 }),
            ("Slot", _) => Column::auto().at_least(34.0),
            ("Size", _) => Column::auto().at_least(40.0),
            _ => Column::auto().at_least(86.0),
        });
    }
    tb.header(rh + 2.0, |mut h| {
        for (title, s) in &cols {
            h.col(|ui| {
                let arrow = if sort == *s { if desc { " v" } else { " ^" } } else { "" };
                if ui.add(egui::Label::new(RichText::new(format!("{title}{arrow}")).strong()).sense(egui::Sense::click())).on_hover_text("Click to sort").clicked() {
                    if sort == *s {
                        desc = !desc;
                    } else {
                        sort = *s;
                        desc = false;
                    }
                }
            });
        }
    })
    .body(|body| {
        body.rows(rh, view.len(), |mut row| {
            let m = &d.methods[view[row.index()]];
            row.set_selected(sel == Some(m.rva));
            for (title, _) in &cols {
                row.col(|ui| match *title {
                    "Name" => {
                        let col = if m.name.starts_with("sub_") { p.muted } else { p.func };
                        ui.add(egui::Label::new(RichText::new(&m.name).monospace().color(col)).truncate()).on_hover_text(if m.evidence.is_empty() { "no extra evidence".to_string() } else { m.evidence.clone() });
                    }
                    "Address" => {
                        ui.label(RichText::new(md.va(m.rva)).monospace().color(p.addr));
                    }
                    "Role" => {
                        let mut t = if m.role == "virtual" && !m.mark.is_empty() { format!("virtual ({})", m.mark) } else { m.role.clone() };
                        if !wide && m.slot >= 0 {
                            t = format!("{t} #{}", m.slot);
                        }
                        ui.label(t);
                    }
                    "Slot" => {
                        ui.label(if m.slot >= 0 { m.slot.to_string() } else { String::new() });
                    }
                    "Size" => {
                        ui.label(m.size.to_string());
                    }
                    _ => {
                        ui.label(RichText::new(conf_text(&m.conf, m.user, &m.source)).color(if m.user { p.accent } else { p.muted }).size(11.5));
                    }
                });
            }
            let r = row.response();
            if r.clicked() {
                sel = Some(m.rva);
            }
            if r.double_clicked() {
                open = Some(m.rva);
            }
            r.context_menu(|ui| {
                if ui.button("Open").clicked() {
                    open = Some(m.rva);
                    ui.close_menu();
                }
                if ui.button("Assign to another class...").clicked() {
                    assign = Some(m.rva);
                    ui.close_menu();
                }
                if ui.button("Remove from this class").on_hover_text("Unassign; the automatic guess will not come back").clicked() {
                    unassign = Some(m.rva);
                    ui.close_menu();
                }
                if ui.button("Copy address").clicked() {
                    acts.push(Action::Copy(md.va(m.rva)));
                    ui.close_menu();
                }
            });
        });
    });
    cs.method_sort = sort;
    cs.method_desc = desc;
    cs.method_sel = sel;
    if let Some(r) = open {
        acts.push(Action::Goto(r));
    }
    if let Some(r) = assign {
        acts.push(Action::Class(ClassAct::BeginAssign(vec![r])));
    }
    if let Some(r) = unassign {
        acts.push(Action::Class(ClassAct::Unassign(vec![r], Some(d.name.clone()))));
    }
}
