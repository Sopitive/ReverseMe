//! The class list (left of the Classes tab).
use super::{chip, conf_text};
use crate::app::action::Action;
use crate::app::class_state::ClassAct;
use crate::app::core::Loaded;
use crate::app::slot::Slot;
use crate::model::classes::{ClassSort, SourceChip};
use crate::ui::theme::pal;
use egui::{RichText, Ui};
use egui_extras::{Column, TableBuilder};

pub fn show(ui: &mut Ui, l: &mut Loaded, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let Slot::Ready(ix) = &l.extra.classes.index else { return };
    let ix = ix.clone();
    let cs = &mut l.extra.classes;
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut cs.filter.text).hint_text("Filter classes...").desired_width(ui.available_width() - 190.0));
        if ui.button("Infer classes...").on_hover_text("Run the automatic inference and review what it proposes").clicked() {
            acts.push(Action::Class(ClassAct::Infer));
        }
        if ui.button("Reload").on_hover_text("Read the class list again").clicked() {
            acts.push(Action::Class(ClassAct::Reload));
        }
    });
    ui.horizontal_wrapped(|ui| {
        for s in SourceChip::ALL {
            if chip(ui, cs.filter.source == s, s.title(), "Where the class came from") {
                cs.filter.source = s;
            }
        }
        if chip(ui, cs.filter.has_ctor, "has constructor", "Only classes with a constructor") {
            cs.filter.has_ctor = !cs.filter.has_ctor;
        }
        if chip(ui, cs.filter.has_virtual, "has virtual", "Only classes with virtual functions") {
            cs.filter.has_virtual = !cs.filter.has_virtual;
        }
    });
    let key = (cs.filter.text.clone(), cs.filter.source as u8, cs.filter.has_ctor, cs.filter.has_virtual, cs.filter.sort as u8, cs.filter.desc, ix.classes.len());
    if cs.visible_key != key {
        cs.visible = ix.visible(&cs.filter);
        cs.visible_key = key;
    }
    ui.label(RichText::new(format!("{} of {} classes", cs.visible.len(), ix.classes.len())).color(p.muted).size(11.5));
    let rh = ui.text_style_height(&egui::TextStyle::Body) + 5.0;
    let mut open: Option<String> = None;
    let sel = cs.selected.clone();
    let mut sort = cs.filter.sort;
    let mut desc = cs.filter.desc;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::remainder().at_least(120.0).clip(true))
        .column(Column::auto().at_least(40.0))
        .column(Column::auto().at_least(40.0))
        .column(Column::auto().at_least(60.0))
        .header(rh + 2.0, |mut h| {
            for (title, s, tip) in [("Class", ClassSort::Name, "Sort by name"), ("Members", ClassSort::Members, "Number of member functions"), ("Virt.", ClassSort::Virtuals, "Virtual functions"), ("Source", ClassSort::Source, "Where the class came from")] {
                h.col(|ui| {
                    let arrow = if sort == s { if desc { " v" } else { " ^" } } else { "" };
                    if ui.add(egui::Label::new(RichText::new(format!("{title}{arrow}")).strong()).sense(egui::Sense::click())).on_hover_text(tip).clicked() {
                        if sort == s {
                            desc = !desc;
                        } else {
                            sort = s;
                            desc = matches!(s, ClassSort::Members | ClassSort::Virtuals);
                        }
                    }
                });
            }
        })
        .body(|body| {
            body.rows(rh, cs.visible.len(), |mut row| {
                let c = &ix.classes[cs.visible[row.index()]];
                row.set_selected(sel.as_deref() == Some(c.name.as_str()));
                row.col(|ui| {
                    let mut t = RichText::new(&c.name).monospace();
                    if c.user {
                        t = t.color(p.accent);
                    }
                    ui.add(egui::Label::new(t).truncate()).on_hover_text(format!("{} {}{}", c.kind, c.name, if c.bases.is_empty() { String::new() } else { format!(" : {}", c.bases.join(", ")) }));
                    if c.ctors > 0 {
                        ui.label(RichText::new("ctor").size(10.0).color(p.good));
                    }
                });
                row.col(|ui| {
                    ui.label(c.members.to_string());
                });
                row.col(|ui| {
                    ui.label(c.virt.to_string());
                });
                row.col(|ui| {
                    ui.label(RichText::new(conf_text(&c.conf, c.user, &c.source)).color(p.muted).size(11.0));
                });
                if row.response().clicked() {
                    open = Some(c.name.clone());
                }
            });
        });
    cs.filter.sort = sort;
    cs.filter.desc = desc;
    if let Some(n) = open {
        acts.push(Action::Class(ClassAct::Open(n)));
    }
}
