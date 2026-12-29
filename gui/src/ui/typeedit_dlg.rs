//! The struct / union / enum editor window (state and jobs in app/typeedit.rs, model in model/structedit.rs).
use crate::app::action::Action;
use crate::app::core::Core;
use crate::app::typeedit::TypeEditAct;
use crate::model::structedit::{num, DraftKind, FieldDraft};
use egui::{Context, RichText};

pub fn show(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some(mut d) = core.dialogs.type_edit.take() else { return };
    let mut open = true;
    let title = match &d.draft { Some(t) if t.original.is_some() => format!("Edit {} {}", t.kind.label(), t.original.as_deref().unwrap_or("")), Some(t) => format!("New {}", t.kind.label()), None => "Edit type".into() };
    egui::Window::new(title).id(egui::Id::new("type-edit")).open(&mut open).collapsible(false).resizable(true).default_width(640.0).default_height(520.0)
        .anchor(egui::Align2::CENTER_TOP, [0.0, 60.0]).show(ctx, |ui| {
        let p = super::theme::pal(ui.ctx());
        if !d.busy.is_empty() { ui.horizontal(|ui| { ui.spinner(); ui.label(&d.busy); }); }
        let Some(t) = d.draft.as_mut() else {
            if !d.error.is_empty() { ui.colored_label(p.bad, &d.error); }
            return;
        };
        egui::Grid::new("te-head").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
            ui.label("Name:");
            ui.add_sized([320.0, 20.0], egui::TextEdit::singleline(&mut t.name).font(egui::TextStyle::Monospace));
            ui.end_row();
            if t.kind != DraftKind::Enum {
                ui.label("Kind:");
                ui.horizontal(|ui| { ui.radio_value(&mut t.kind, DraftKind::Struct, "struct"); ui.radio_value(&mut t.kind, DraftKind::Union, "union"); });
                ui.end_row();
                ui.label("Size:");
                ui.horizontal(|ui| {
                    ui.add_sized([90.0, 20.0], egui::TextEdit::singleline(&mut t.size).font(egui::TextStyle::Monospace));
                    if let Some(s) = num(&t.size) { ui.label(RichText::new(format!("{s} bytes")).color(p.muted)); }
                });
                ui.end_row();
            }
        });
        if t.original.as_deref().is_some_and(|o| o != t.name.trim()) {
            ui.label(RichText::new("Renaming also renames its uses in other types' fields and in typedefs.").color(p.muted).size(11.5));
        }
        ui.separator();
        let h = (ui.available_height() - 110.0).max(140.0);
        egui::ScrollArea::vertical().max_height(h).auto_shrink([false, false]).show(ui, |ui| {
            if t.kind == DraftKind::Enum {
                let mut del = None;
                egui::Grid::new("te-values").num_columns(3).striped(true).show(ui, |ui| {
                    ui.label(RichText::new("Name").color(p.muted)); ui.label(RichText::new("Value").color(p.muted)); ui.label(""); ui.end_row();
                    for (i, (n, v)) in t.values.iter_mut().enumerate() {
                        ui.add_sized([260.0, 20.0], egui::TextEdit::singleline(n).font(egui::TextStyle::Monospace));
                        ui.add_sized([120.0, 20.0], egui::TextEdit::singleline(v).font(egui::TextStyle::Monospace));
                        if ui.small_button("x").on_hover_text("Remove this value").clicked() { del = Some(i); }
                        ui.end_row();
                    }
                });
                if let Some(i) = del { t.values.remove(i); }
                if ui.button("+ Add value").clicked() {
                    let next = t.values.last().and_then(|(_, v)| v.trim().parse::<i64>().ok()).map(|x| x + 1).unwrap_or(0);
                    t.values.push((String::new(), next.to_string()));
                }
            } else {
                let mut del = None;
                egui::Grid::new("te-fields").num_columns(5).striped(true).show(ui, |ui| {
                    for h in ["Offset", "Type", "Name", "Array", ""] { ui.label(RichText::new(h).color(p.muted)); }
                    ui.end_row();
                    for (i, f) in t.fields.iter_mut().enumerate() {
                        ui.add_sized([70.0, 20.0], egui::TextEdit::singleline(&mut f.off).font(egui::TextStyle::Monospace));
                        ui.add_sized([200.0, 20.0], egui::TextEdit::singleline(&mut f.ty).font(egui::TextStyle::Monospace).hint_text("uint32_t, s_foo *"));
                        ui.add_sized([180.0, 20.0], egui::TextEdit::singleline(&mut f.name).font(egui::TextStyle::Monospace));
                        ui.add_sized([50.0, 20.0], egui::TextEdit::singleline(&mut f.dims).font(egui::TextStyle::Monospace));
                        if ui.small_button("x").on_hover_text("Remove this field").clicked() { del = Some(i); }
                        ui.end_row();
                    }
                });
                if let Some(i) = del { t.fields.remove(i); }
                ui.horizontal(|ui| {
                    if ui.button("+ Add field").on_hover_text("A new field after the last one").clicked() {
                        let at = t.fields.iter().filter_map(|f| num(&f.off)).max().map(|o| o + 4).unwrap_or(0);
                        t.fields.push(FieldDraft { off: format!("0x{at:X}"), ty: "uint32_t".into(), name: format!("field_{at:X}"), ..Default::default() });
                    }
                    if ui.button("Sort by offset").clicked() { t.sort(); }
                });
            }
        });
        ui.separator();
        if !d.error.is_empty() { ui.colored_label(p.bad, &d.error); }
        if !d.report.is_empty() { ui.label(RichText::new(&d.report).monospace().size(11.5)); }
        let idle = d.busy.is_empty();
        ui.horizontal(|ui| {
            if ui.add_enabled(idle, egui::Button::new("Check")).on_hover_text("Lay it out with the rest of the user types and report sizes, notes and assert problems; writes nothing").clicked() { acts.push(Action::TypeEdit(TypeEditAct::Check)); }
            if ui.add_enabled(idle, super::widgets::primary(ui.ctx(), "Save")).on_hover_text("Write it to the user type store (Ctrl+Z undoes); open functions decompile again with it").clicked() { acts.push(Action::TypeEdit(TypeEditAct::Save)); }
            if t.original.is_some() {
                if d.confirm_delete {
                    if ui.add_enabled(idle, egui::Button::new(RichText::new("Really delete").color(p.bad))).clicked() { acts.push(Action::TypeEdit(TypeEditAct::Delete)); }
                } else if ui.add_enabled(idle, egui::Button::new("Delete type")).clicked() { d.confirm_delete = true; }
            }
            if ui.button("Cancel").clicked() { acts.push(Action::TypeEdit(TypeEditAct::Close)); }
        });
    });
    if !open { acts.push(Action::TypeEdit(TypeEditAct::Close)); }
    core.dialogs.type_edit = Some(d);
}
