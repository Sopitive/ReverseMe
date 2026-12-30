//! The windows of the class layer: Assign to class, the constructor chooser, the inference proposals.
use crate::app::action::Action;
use crate::app::class_state::ClassAct;
use crate::app::core::{Core, Screen};
use crate::app::slot::Slot;
use crate::model::classes::{plan, RoleChoice};
use crate::ui::theme::pal;
use egui::{Context, Key, RichText};

pub fn dialogs(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    assign(ctx, core, acts);
    chooser(ctx, core, acts);
    proposals(ctx, core, acts);
}

fn assign(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Screen::Main(l) = &mut core.screen else { return };
    let md = l.md.clone();
    let cs = &mut l.extra.classes;
    let ix = match &cs.index {
        Slot::Ready(ix) => ix.clone(),
        _ => Default::default(),
    };
    let Some(dlg) = cs.assign.as_mut() else { return };
    let mut close = false;
    let mut apply: Option<crate::model::classes::AssignForm> = None;
    egui::Window::new("Assign to class").collapsible(false).resizable(true).default_width(520.0).anchor(egui::Align2::CENTER_TOP, [0.0, 70.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        let f = &mut dlg.form;
        if f.fns.len() == 1 {
            ui.label(RichText::new(md.name_of(f.fns[0])).monospace().strong());
            ui.label(RichText::new(md.va(f.fns[0])).color(p.muted));
        } else {
            ui.label(RichText::new(format!("{} functions", f.fns.len())).strong());
            ui.label(RichText::new(f.fns.iter().take(4).map(|r| md.name_of(*r)).collect::<Vec<_>>().join(", ") + if f.fns.len() > 4 { ", ..." } else { "" }).monospace().size(12.0).color(p.muted));
        }
        ui.separator();
        ui.label("Class (type to search; a name that does not exist yet creates the class):");
        let r = ui.add(egui::TextEdit::singleline(&mut f.class).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace).hint_text("c_widget"));
        if !r.has_focus() && f.class.is_empty() {
            r.request_focus();
        }
        let sug = ix.suggest(&f.class, 6);
        let exact = ix.get(f.class.trim()).is_some();
        if !exact {
            ui.horizontal_wrapped(|ui| {
                for c in sug {
                    if ui.small_button(RichText::new(&c.name).monospace()).on_hover_text(format!("{} members, {}", c.members, c.source)).clicked() {
                        f.class = c.name.clone();
                    }
                }
            });
        }
        if let Some(c) = ix.get(f.class.trim()) {
            ui.label(RichText::new(format!("existing class: {} members, {} virtual{}", c.members, c.virt, if c.bases.is_empty() { String::new() } else { format!(", derives from {}", c.bases.join(", ")) })).color(p.good).size(12.0));
        } else if !f.class.trim().is_empty() {
            ui.label(RichText::new("New class").strong());
            egui::Grid::new("newclass").num_columns(2).show(ui, |ui| {
                ui.label("Base classes");
                ui.add(egui::TextEdit::singleline(&mut f.bases).hint_text("c_object, c_other (comma separated, optional)").desired_width(300.0));
                ui.end_row();
                ui.label("Vtable address");
                ui.add(egui::TextEdit::singleline(&mut f.vtable).hint_text("0x... (optional)").desired_width(300.0));
                ui.end_row();
                ui.label("Size in bytes");
                ui.add(egui::TextEdit::singleline(&mut f.size).hint_text("0x58 (optional)").desired_width(300.0));
                ui.end_row();
            });
        }
        ui.horizontal(|ui| {
            ui.label("Role");
            egui::ComboBox::from_id_salt("assign_role").selected_text(f.role.title()).show_ui(ui, |ui| {
                for r in RoleChoice::ALL {
                    ui.selectable_value(&mut f.role, r, r.title());
                }
            });
            if f.role == RoleChoice::Virtual {
                ui.label("slot");
                ui.add(egui::TextEdit::singleline(&mut f.slot).desired_width(40.0));
            }
        });
        ui.checkbox(&mut f.rename, "Also rename to Class::method").on_hover_text("Constructors and destructors are named after the class; a name the function already has is kept and prefixed.");
        if f.rename && f.fns.len() == 1 {
            ui.horizontal(|ui| {
                ui.label("Member name");
                ui.add(egui::TextEdit::singleline(&mut f.name).hint_text("(automatic)").desired_width(220.0));
            });
        }
        let md2 = md.clone();
        let nf = move |r: u64| md2.name_of(r);
        match plan(f, &ix, &md.name, &nf) {
            Ok(pl) => {
                ui.separator();
                ui.label(RichText::new("What will happen").strong());
                for line in &pl.preview {
                    ui.label(RichText::new(line).size(12.5));
                }
                dlg.error.clear();
            }
            Err(e) => {
                dlg.error = e;
            }
        }
        if !dlg.error.is_empty() {
            ui.colored_label(p.bad, &dlg.error);
        }
        ui.horizontal(|ui| {
            let ok = dlg.error.is_empty();
            if ui.add_enabled(ok, egui::Button::new("Apply")).clicked() || (ok && ui.input(|i| i.key_pressed(Key::Enter) && i.modifiers.command)) {
                apply = Some(dlg.form.clone());
            }
            if ui.button("Cancel").clicked() {
                close = true;
            }
            ui.label(RichText::new("Ctrl+Enter applies").color(p.muted).size(11.0));
        });
    });
    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        close = true;
    }
    if let Some(f) = apply {
        acts.push(Action::Class(ClassAct::Assign(f)));
    } else if close {
        cs.assign = None;
    }
}

fn chooser(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Screen::Main(l) = &mut core.screen else { return };
    let md = l.md.clone();
    let Some((name, ctor, cands)) = l.extra.classes.chooser.clone() else { return };
    let mut close = false;
    let what = if ctor { "constructor" } else { "destructor" };
    egui::Window::new(format!("Which {what} of {name}?")).collapsible(false).resizable(true).anchor(egui::Align2::CENTER_TOP, [0.0, 90.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.label(RichText::new("Several functions look like it. The best guess is first.").color(p.muted));
        for (rva, nm, why) in &cands {
            ui.horizontal(|ui| {
                if ui.link(RichText::new(nm).monospace()).clicked() {
                    acts.push(Action::Goto(*rva));
                    close = true;
                }
                ui.label(RichText::new(md.va(*rva)).monospace().color(p.addr));
                ui.label(RichText::new(why).color(p.muted).size(11.5));
            });
        }
        if ui.button("Close").clicked() {
            close = true;
        }
    });
    if close || ctx.input(|i| i.key_pressed(Key::Escape)) {
        l.extra.classes.chooser = None;
    }
}

fn proposals(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Screen::Main(l) = &mut core.screen else { return };
    let md = l.md.clone();
    if !l.extra.classes.infer.open {
        return;
    }
    let mut open = true;
    let st = &mut l.extra.classes.infer;
    egui::Window::new("Inferred classes").open(&mut open).resizable(true).default_width(760.0).default_height(520.0).anchor(egui::Align2::CENTER_TOP, [0.0, 70.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        match &st.proposals {
            Slot::Ready(v) => {
                ui.label(RichText::new(format!("{}. Showing the new ones; your own choices are never changed.", st.summary)).color(p.muted));
                ui.horizontal(|ui| {
                    ui.label("Show:");
                    for (t, r) in [("all", 0u8), ("medium and high confidence", 2), ("high only", 3)] {
                        ui.selectable_value(&mut st.min_conf, r, t);
                    }
                    if ui.button("Store all proposals").on_hover_text("Saves every proposal as an automatic guess (by=infer). You can still override any of them.").clicked() {
                        acts.push(Action::Class(ClassAct::ApplyAllProposals));
                    }
                });
                ui.separator();
                let min = st.min_conf;
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    let mut shown = 0;
                    for pr in v.iter() {
                        if crate::model::classes::detail::conf_rank(&pr.conf) < min || pr.status == "user" || pr.status == "same" {
                            continue;
                        }
                        shown += 1;
                        if shown > 400 {
                            ui.label(RichText::new("... more (raise the confidence filter)").color(p.muted));
                            break;
                        }
                        ui.horizontal(|ui| {
                            if ui.small_button("Accept").on_hover_text("Make this your own decision").clicked() {
                                acts.push(Action::Class(ClassAct::Accept(pr.fn_rva, pr.class.clone(), pr.role.clone(), pr.slot)));
                            }
                            if ui.small_button("Reject").on_hover_text("Not a member; never propose it again").clicked() {
                                acts.push(Action::Class(ClassAct::Unassign(vec![pr.fn_rva], Some(pr.class.clone()))));
                            }
                            if ui.link(RichText::new(md.name_of(pr.fn_rva)).monospace()).clicked() {
                                acts.push(Action::Goto(pr.fn_rva));
                            }
                            ui.label(RichText::new(format!("-> {} ({}{})", pr.class, pr.role, if pr.slot >= 0 { format!(" slot {}", pr.slot) } else { String::new() })).monospace());
                            ui.label(RichText::new(format!("{}/{}", pr.source, pr.conf)).color(p.muted).size(11.0)).on_hover_text(&pr.evidence);
                        });
                    }
                    if shown == 0 {
                        ui.label("Nothing new to propose at this confidence.");
                    }
                });
            }
            Slot::Loading { .. } => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Looking for classes...");
                });
            }
            Slot::Failed(e) => {
                ui.colored_label(p.bad, &e.message);
            }
            Slot::Empty => {}
        }
    });
    if !open {
        l.extra.classes.infer.open = false;
    }
}
