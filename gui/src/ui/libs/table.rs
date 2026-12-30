//! The member table: sortable, filterable, optionally grouped by class; double-click opens the function.
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::lib_state::LibAct;
use crate::app::slot::Slot;
use crate::model::libs::{Col, Decision, Row, Status};
use crate::ui::theme::{mono, pal, Pal};
use egui::{Color32, RichText, Ui};
use egui_extras::{Column, TableBuilder};

enum Item {
    Group(String, usize),
    Row(usize),
}

pub fn conf_color(c: f32, p: &Pal) -> Color32 {
    if c >= 0.8 { p.good } else if c >= 0.5 { p.accent } else { p.muted }
}

pub fn status_color(s: Status, p: &Pal) -> Color32 {
    match s {
        Status::Named => p.good,
        Status::Proposed => p.accent,
        Status::Unnamed => p.muted,
        Status::Rejected => p.bad,
    }
}

fn items(rows: &[Row], group: bool) -> Vec<Item> {
    if !group {
        return (0..rows.len()).map(Item::Row).collect();
    }
    let mut out = vec![];
    let mut i = 0;
    while i < rows.len() {
        let g = rows[i].group.clone();
        let n = rows[i..].iter().take_while(|r| r.group == g).count();
        out.push(Item::Group(if g.is_empty() { "(ungrouped)".into() } else { g }, n));
        out.extend((i..i + n).map(Item::Row));
        i += n;
    }
    out
}

pub fn show(ui: &mut Ui, l: &mut Loaded, lib: &str, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    match l.extra.libs.members.get(lib) {
        Some(Slot::Loading { since, .. }) => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Listing the functions... {}s", since.elapsed().as_secs()));
            });
            return;
        }
        Some(Slot::Ready(_)) => {}
        _ => {
            acts.push(Action::Lib(LibAct::LoadMembers(lib.to_string())));
            return;
        }
    }
    let rows = std::mem::take(&mut l.extra.libs.rows);
    let md = l.md.clone();
    let q = l.extra.libs.q.clone();
    let list = items(&rows, q.group);
    ui.label(RichText::new(format!("{} functions shown. Click a column to sort; double-click a row to open the function; Ctrl/Shift+click selects several.", rows.len())).color(p.muted).size(11.5));
    let rh = ui.text_style_height(&egui::TextStyle::Body) + 5.0;
    let (mut sort, mut desc) = (q.sort, q.desc);
    let mut ls_sel = std::mem::take(&mut l.extra.libs.sel);
    let mut anchor = l.extra.libs.anchor;
    let mut focus = l.extra.libs.focus;
    let mut edit = l.extra.libs.edit.take();
    let mono_font = mono(ui.ctx());
    let cols: [(&str, Option<Col>); 9] = [
        ("Address", Some(Col::Address)),
        ("Current name", Some(Col::Name)),
        ("Proposed name", Some(Col::Proposed)),
        ("Tier", None),
        ("Conf", Some(Col::Conf)),
        ("Size", Some(Col::Size)),
        ("Status", Some(Col::Status)),
        ("Callers", Some(Col::FanIn)),
        ("", None),
    ];
    let mods = ui.input(|i| i.modifiers);
    let tb = TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::auto().at_least(96.0))
        .column(Column::initial(170.0).at_least(110.0).clip(true))
        .column(Column::initial(170.0).at_least(110.0).clip(true))
        .column(Column::auto().at_least(40.0))
        .column(Column::auto().at_least(40.0))
        .column(Column::auto().at_least(40.0))
        .column(Column::auto().at_least(66.0))
        .column(Column::auto().at_least(64.0))
        .column(Column::auto().at_least(150.0));
    let (mut open, mut ops): (Option<u64>, Vec<LibAct>) = (None, vec![]);
    let lib_s = lib.to_string();
    let mut new_edit: Option<(u64, String)> = None;
    tb.header(rh + 2.0, |mut h| {
        for (t, c) in cols {
            h.col(|ui| {
                let arrow = match c {
                    Some(c) if c == sort => if desc { " \u{2193}" } else { " \u{2191}" },
                    _ => "",
                };
                let r = ui.add(egui::Label::new(RichText::new(format!("{t}{arrow}")).strong()).sense(egui::Sense::click()));
                if let (Some(c), true) = (c, r.on_hover_text("Click to sort").clicked()) {
                    if sort == c { desc = !desc } else { sort = c; desc = false }
                }
            });
        }
    })
    .body(|body| {
        body.rows(rh, list.len(), |mut row| {
            let ix = match &list[row.index()] {
                Item::Group(g, n) => {
                    row.col(|ui| {
                        ui.label(RichText::new(format!("{g}  ({n})")).strong().color(p.accent));
                    });
                    return;
                }
                Item::Row(i) => *i,
            };
            let r = &rows[ix];
            row.set_selected(ls_sel.contains(&r.rva) || focus == Some(r.rva));
            row.col(|ui| {
                ui.label(RichText::new(md.va(r.rva)).font(mono_font.clone()).color(p.addr));
            });
            row.col(|ui| {
                let c = if r.named { p.text } else { p.muted };
                ui.add(egui::Label::new(RichText::new(&r.current).font(mono_font.clone()).color(c)).truncate());
            });
            row.col(|ui| {
                if let Some((rv, t)) = edit.as_mut().filter(|(rv, _)| *rv == r.rva) {
                    let te = ui.add(egui::TextEdit::singleline(t).desired_width(ui.available_width()));
                    te.request_focus();
                    if te.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        ops.push(LibAct::Edit(lib_s.clone(), *rv, t.clone()));
                        t.clear();
                    } else if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        t.clear();
                    }
                    return;
                }
                match (&r.proposal, r.locked) {
                    (Some(pr), true) => {
                        ui.add(egui::Label::new(RichText::new(format!("{}  (locked: you named it)", pr.name)).font(mono_font.clone()).color(p.muted).strikethrough()).truncate());
                    }
                    (Some(pr), false) => {
                        let n = r.new_name().unwrap_or_else(|| pr.name.clone());
                        let col = if r.status == Status::Rejected { p.bad } else { p.accent };
                        let t = RichText::new(n).font(mono_font.clone()).color(col);
                        ui.add(egui::Label::new(if r.status == Status::Rejected { t.strikethrough() } else { t.italics() }).truncate());
                    }
                    _ => {}
                }
            });
            row.col(|ui| {
                if let Some(pr) = &r.proposal {
                    ui.label(RichText::new(&pr.tier).size(11.0).background_color(p.sel_bg));
                }
            });
            row.col(|ui| match &r.proposal {
                Some(pr) => {
                    ui.label(RichText::new(format!("{:.2}", pr.conf)).color(conf_color(pr.conf, &p)));
                }
                None => {
                    ui.label(RichText::new(format!("{:.2}", r.member_conf)).color(p.muted).size(10.5)).on_hover_text("How sure the library membership is");
                }
            });
            row.col(|ui| {
                ui.label(r.size.to_string());
            });
            row.col(|ui| {
                ui.label(RichText::new(r.status.label()).color(status_color(r.status, &p)));
            });
            let mut show_callers = false;
            row.col(|ui| {
                show_callers |= fan_in_badge(ui, r, &p);
            });
            row.col(|ui| actions(ui, r, &lib_s, &mut ops, &mut new_edit));
            if show_callers {
                acts.push(Action::ShowCallers(r.rva));
            }
            let resp = row.response();
            if resp.clicked() {
                let m = mods;
                if m.shift {
                    let a = anchor.and_then(|a| rows.iter().position(|x| x.rva == a)).unwrap_or(ix);
                    for k in a.min(ix)..=a.max(ix) {
                        ls_sel.insert(rows[k].rva);
                    }
                } else if m.command {
                    if !ls_sel.remove(&r.rva) {
                        ls_sel.insert(r.rva);
                    }
                    anchor = Some(r.rva);
                } else {
                    ls_sel.clear();
                    ls_sel.insert(r.rva);
                    anchor = Some(r.rva);
                }
                focus = Some(r.rva);
            }
            if resp.double_clicked() {
                open = Some(r.rva);
            }
            resp.context_menu(|ui| {
                let label = if r.fan_in == 1 { "Show caller  (1)".to_string() } else { format!("Show callers  ({})", r.fan_in) };
                if ui.button(label).on_hover_text("Open this function and switch the right panel to Calls — same as clicking the count, or opening the function and picking Calls yourself").clicked() {
                    acts.push(Action::ShowCallers(r.rva));
                    ui.close_menu();
                }
                if ui.button("Open function").clicked() {
                    acts.push(Action::Goto(r.rva));
                    ui.close_menu();
                }
            });
        });
    });
    let ls = &mut l.extra.libs;
    ls.rows = rows;
    ls.sel = ls_sel;
    ls.anchor = anchor;
    ls.focus = focus;
    ls.edit = new_edit.or(edit.filter(|(_, t)| !t.is_empty()));
    if (sort, desc) != (q.sort, q.desc) {
        ls.q.sort = sort;
        ls.q.desc = desc;
        ls.dirty = true;
    }
    acts.extend(ops.into_iter().map(Action::Lib));
    if let Some(r) = open {
        acts.push(Action::Goto(r));
    }
}

/// Visible, clickable fan-in count (consistent with the main function list's x{fan_in} and its
/// Callers sort): the one-click affordance for "what calls this", independent of the right-click
/// menu, and working the same for proposed/unnamed rows as for named ones. Returns true when
/// clicked (the caller pushes Action::ShowCallers; done there so the whole row stays `Row`-local).
fn fan_in_badge(ui: &mut Ui, r: &Row, p: &Pal) -> bool {
    if r.fan_in == 0 {
        ui.label(RichText::new("0").color(p.muted).size(11.0));
        return false;
    }
    let t = RichText::new(format!("\u{2190} {}", r.fan_in)).size(11.5).color(p.accent);
    ui.add(egui::Button::new(t).small()).on_hover_text(format!("{} caller(s). Click to open this function and see who calls it (Calls panel).", r.fan_in)).clicked()
}

fn actions(ui: &mut Ui, r: &Row, lib: &str, ops: &mut Vec<LibAct>, start_edit: &mut Option<(u64, String)>) {
    if r.proposal.is_none() || r.locked || r.named {
        return;
    }
    if r.decision == Decision::Rejected {
        if ui.small_button("Restore").clicked() {
            ops.push(LibAct::Restore(lib.to_string(), vec![r.rva]));
        }
        return;
    }
    if ui.small_button("Accept").on_hover_text("Write this name now").clicked() {
        ops.push(LibAct::Accept(lib.to_string(), vec![r.rva]));
    }
    if ui.small_button("Reject").clicked() {
        ops.push(LibAct::Reject(lib.to_string(), vec![r.rva]));
    }
    if ui.small_button("Edit").on_hover_text("Accept under a different name").clicked() {
        *start_edit = Some((r.rva, r.new_name().unwrap_or_default()));
    }
}
