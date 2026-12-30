//! Generic sortable, filterable, virtualised table used by Strings, Imports, Exports, ...
use super::theme::pal;
use crate::app::action::Action;
use crate::app::slot::Slot;
use crate::app::tabs::{TableId, TableState};
use crate::model::tables::Table;
use egui::{RichText, Ui};
use egui_extras::{Column, TableBuilder};

pub mod types_view;

/// Split a filter into `column:value` constraints (only for a column this table has) and the free
/// text left over, all lowercased. `kind:enum origin:imported vec` -> ([(kind, enum), (origin, imported)], "vec").
pub fn split_filter(filter: &str, cols: &[String]) -> (Vec<(usize, String)>, String) {
    let mut cons = vec![];
    let mut free: Vec<&str> = vec![];
    for w in filter.split_whitespace() {
        if let Some((c, v)) = w.split_once(':') {
            if let Some(ci) = cols.iter().position(|x| x.eq_ignore_ascii_case(c)) {
                if !v.is_empty() {
                    cons.push((ci, v.to_lowercase()));
                }
                continue;
            }
        }
        free.push(w);
    }
    let text = if cons.is_empty() { filter.trim().to_lowercase() } else { free.join(" ").to_lowercase() };
    (cons, text)
}

pub fn rebuild_view(ts: &mut TableState, t: &Table) {
    let key = (ts.filter.clone(), ts.sort_col, ts.sort_desc, t.rows.len());
    if ts.view_key == key && !ts.view.is_empty() || (ts.view_key == key && t.rows.is_empty()) {
        return;
    }
    let (cons, f) = split_filter(&ts.filter, &t.cols);
    let mut v: Vec<u32> = (0..t.rows.len() as u32)
        .filter(|&i| {
            let r = &t.rows[i as usize];
            cons.iter().all(|(c, val)| r.get(*c).is_some_and(|x| x.to_lowercase().contains(val.as_str()))) && (f.is_empty() || r.iter().any(|c| c.to_lowercase().contains(&f)))
        })
        .collect();
    if let Some(c) = ts.sort_col {
        v.sort_by(|&a, &b| {
            let (x, y) = (&t.rows[a as usize][c], &t.rows[b as usize][c]);
            match (x.parse::<f64>().ok().or_else(|| crate::util::parse_num(x).map(|n| n as f64)), y.parse::<f64>().ok().or_else(|| crate::util::parse_num(y).map(|n| n as f64))) {
                (Some(p), Some(q)) => p.partial_cmp(&q).unwrap_or(std::cmp::Ordering::Equal),
                _ => x.to_lowercase().cmp(&y.to_lowercase()),
            }
        });
        if ts.sort_desc {
            v.reverse();
        }
    }
    ts.view = v;
    ts.view_key = key;
}

/// RVA to open for a clicked row.
pub fn row_target(t: &Table, row: &[String], image_base: u64) -> Option<u64> {
    if let Some(fi) = t.cols.iter().position(|c| c == "func" || c == "in_rva") {
        if let Some(v) = crate::util::parse_num(&row[fi]).filter(|v| *v != 0) {
            return Some(v);
        }
    }
    let c = t.addr_col?;
    // 0 here is never a real address to navigate to (the image's own header,
    // not a function/class/etc. a row could legitimately point at) -- the
    // func/in_rva path above already filters it; a query that COALESCEs an
    // unresolved target to 0 (e.g. a class with no vtable) used to slip
    // through this fallback and land in the Hex tab at the image header
    // instead of showing "nothing to go to". Defense-in-depth: the real fix
    // is not emitting 0 for "no answer" in the first place (see sources.rs).
    let v = crate::util::parse_num(&row[c]).filter(|v| *v != 0)?;
    Some(if v >= image_base { v - image_base } else { v })
}

/// A readable heading for a result column (`call_sites` -> "Call sites"). The SQL console keeps the raw names.
fn heading(col: &str) -> String {
    match col {
        "rva" | "va" | "iat_rva" => "Address".into(),
        "func" => "Used in".into(),
        "refs" => "Uses".into(),
        "dll" => "DLL".into(),
        _ => { let t = col.strip_prefix("n_").unwrap_or(col).replace('_', " "); let mut c = t.chars(); c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default() }
    }
}

pub fn show(ui: &mut Ui, id: TableId, ts: &mut TableState, image_base: u64, md: &crate::model::ModuleData, acts: &mut Vec<Action>) {
    if id == TableId::Types {
        return types_view::show(ui, ts, image_base, acts);
    }
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        ui.label(RichText::new(id.title()).heading());
        ui.add(egui::TextEdit::singleline(&mut ts.filter).hint_text("Filter...").desired_width(220.0));
        if ui.button("Reload").clicked() {
            acts.push(Action::LoadTable(id));
        }
        if let Slot::Ready(t) = &ts.data {
            ui.label(RichText::new(format!("{} of {} rows", ts.view.len(), t.rows.len())).color(p.muted));
            if ui.button("Copy as table").on_hover_text("Copy the rows as tab-separated text").clicked() {
                acts.push(Action::Copy(t.to_tsv()));
            }
        }
    });
    ui.label(RichText::new(format!("{}  Double-click a row to open it.", id.help())).color(p.muted));
    ui.separator();
    body(ui, Some(id), ts, image_base, Some(md), acts);
}

pub fn show_body(ui: &mut Ui, id: Option<TableId>, ts: &mut TableState, image_base: u64, acts: &mut Vec<Action>) {
    body(ui, id, ts, image_base, None, acts)
}

fn body(ui: &mut Ui, id: Option<TableId>, ts: &mut TableState, image_base: u64, md: Option<&crate::model::ModuleData>, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    match &ts.data {
        Slot::Ready(t) if t.cols.is_empty() => {
            ui.label(RichText::new("Nothing found in this file for this view.").color(p.muted));
        }
        Slot::Ready(_) => {
            let t = if let Slot::Ready(t) = std::mem::take(&mut ts.data) { t } else { unreachable!() };
            rebuild_view(ts, &t);
            grid(ui, &t, ts, image_base, md, acts);
            ts.data = Slot::Ready(t);
        }
        Slot::Loading { .. } => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Loading...");
            });
        }
        Slot::Failed(e) => {
            ui.colored_label(p.bad, &e.message);
            ui.label(RichText::new(format!("Command: {}", e.command)).monospace().size(11.0).color(p.muted));
            if ui.button("Copy details").clicked() {
                acts.push(Action::Copy(e.report()));
            }
        }
        Slot::Empty => {
            if let Some(id) = id {
                acts.push(Action::LoadTable(id));
            }
        }
    }
}

fn grid(ui: &mut Ui, t: &Table, ts: &mut TableState, image_base: u64, md: Option<&crate::model::ModuleData>, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let rh = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
    let n = t.cols.len();
    let scroll_to = ui.ctx().data_mut(|d| d.remove_temp::<usize>(types_view::scroll_key()));
    // The text column gets the room the short columns leave. (A remainder column in the middle of a resizable
    // table keeps the width of its first frame, before the others are measured.)
    let others: f32 = t.cols.iter().filter(|c| *c != "text").map(|c| if c == "func" { 178.0 } else { 72.0 }).sum();
    let text_w = (ui.available_width() - others - 16.0).max(160.0);
    let mut tb = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click()).cell_layout(egui::Layout::left_to_right(egui::Align::Center));
    for i in 0..n {
        tb = tb.column(if t.cols[i] == "text" {
            Column::initial(text_w).at_least(80.0).clip(true)
        } else if i + 1 == n && t.cols.iter().any(|c| c == "text") {
            Column::auto().at_least(56.0).clip(true)
        } else if i + 1 == n {
            Column::remainder().at_least(80.0)
        } else if t.cols[i] == "func" && md.is_some() {
            Column::initial(170.0).at_least(60.0).clip(true)
        } else if matches!(t.cols[i].as_str(), "name" | "display" | "class") {
            // auto-sizing measures only the first rows; a long type / symbol name column gets real room
            Column::initial(220.0).at_least(60.0).clip(true)
        } else {
            Column::auto().at_least(50.0).clip(true)
        });
    }
    // a link elsewhere (the Types tab's member types) asked to bring a row into view
    if let Some(to) = scroll_to {
        if let Some(pos) = ts.view.iter().position(|&r| r as usize == to) {
            tb = tb.scroll_to_row(pos, Some(egui::Align::Center));
        }
    }
    let mut click: Option<usize> = None;
    let mut sel: Option<usize> = None;
    tb.header(rh + 4.0, |mut h| {
        for (i, c) in t.cols.iter().enumerate() {
            h.col(|ui| {
                let arrow = if ts.sort_col == Some(i) { if ts.sort_desc { " \u{2193}" } else { " \u{2191}" } } else { "" };
                if ui.add(egui::Label::new(RichText::new(format!("{}{}", if md.is_some() { heading(c) } else { c.clone() }, arrow)).strong()).selectable(false).sense(egui::Sense::click())).on_hover_text(format!("Click to sort. Type {c}:value in the filter to match this column only.")).clicked() {
                    if ts.sort_col == Some(i) {
                        ts.sort_desc = !ts.sort_desc;
                    } else {
                        ts.sort_col = Some(i);
                        ts.sort_desc = false;
                    }
                }
            });
        }
    })
    .body(|body| {
        body.rows(rh, ts.view.len(), |mut row| {
            let ri = ts.view[row.index()] as usize;
            row.set_selected(ts.selected == Some(ri));
            let r = &t.rows[ri];
            let mut rects: Vec<egui::Rect> = vec![];
            for (ci, cell) in r.iter().enumerate() {
                let (rect, _) = row.col(|ui| {
                    let is_addr = Some(ci) == t.addr_col || t.cols[ci] == "func";
                    // "used in": the function's name; 0 means nothing refers to it
                    if let (Some(md), "func") = (md, t.cols[ci].as_str()) {
                        match crate::util::parse_num(cell).filter(|v| *v != 0) {
                            Some(v) => { ui.add(egui::Label::new(RichText::new(md.name_of(v)).monospace()).truncate()); }
                            None => { ui.label(RichText::new("\u{2013}").color(p.faint)); }
                        }
                        return;
                    }
                    let txt = if is_addr { RichText::new(cell).monospace().color(p.addr) } else { RichText::new(cell) };
                    ui.add(egui::Label::new(txt).truncate());
                });
                rects.push(rect);
            }
            let resp = row.response();
            // which cell was right-clicked: remembered when the menu opens (the pointer moves afterwards)
            let cell_key = resp.id.with("menu-cell");
            if resp.secondary_clicked() {
                let c = resp.interact_pointer_pos().and_then(|pp| rects.iter().position(|q| q.x_range().contains(pp.x)));
                resp.ctx.data_mut(|d| d.insert_temp(cell_key, c));
            }
            if resp.clicked() {
                sel = Some(ri);
            }
            if resp.double_clicked() {
                click = Some(ri);
            }
            resp.context_menu(|ui| {
                let col: Option<usize> = ui.ctx().data(|d| d.get_temp(cell_key)).flatten();
                if let Some(c) = col.filter(|c| *c < r.len()) {
                    if ui.button(format!("Copy cell ({})", t.cols[c])).clicked() {
                        acts.push(Action::CopyLabeled(r[c].clone(), "cell".into()));
                        ui.close_menu();
                    }
                }
                if ui.button("Copy row").clicked() {
                    acts.push(Action::CopyLabeled(r.join("\t"), "row".into()));
                    ui.close_menu();
                }
                if let Some(tg) = row_target(t, r, image_base) {
                    if ui.button("Open").clicked() {
                        acts.push(Action::GotoAddr(tg));
                        ui.close_menu();
                    }
                }
            });
        });
    });
    if sel.is_some() {
        ts.selected = sel;
    }
    if let Some(ri) = click {
        ts.selected = Some(ri);
        if let Some(tg) = row_target(t, &t.rows[ri], image_base) {
            acts.push(Action::GotoAddr(tg));
        }
    }
}
