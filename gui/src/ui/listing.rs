//! The Data tab's listing (Ghidra-style): one row per data item -- address, bytes, xref count, label, `dq <name>` /
//! string / number -- with pointers clickable, the navigated address highlighted, and more data read in as the
//! view is scrolled to either edge. The rows come from `model::listing::build_rows`.
use crate::model::xrefs::XrefQuery;
use super::theme::{mono, pal};
use crate::app::action::Action;
use crate::app::extra::{DataView, ListingState};
use crate::app::slot::Slot;
use crate::model::listing::{row_of, Row, RowKind};
use egui::{Align2, RichText, Sense, Ui, Vec2};

/// Column starts, in character widths.
const C_BYTES: f32 = 22.0;
const C_XREF: f32 = 47.0;
const C_LABEL: f32 = 57.0;
const LABEL_W: usize = 34;
const C_MNEM: f32 = 92.0;
const C_VALUE: f32 = 100.0;

pub fn show(ui: &mut Ui, ls: &mut ListingState, md: &crate::model::ModuleData, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let doc = match &ls.doc {
        Slot::Ready(d) => d.clone(),
        Slot::Loading { .. } => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new("Reading data...").color(p.muted));
            });
            return;
        }
        Slot::Failed(e) => {
            ui.colored_label(p.bad, &e.message);
            return;
        }
        Slot::Empty => {
            ui.label(RichText::new("Type an address above, or click a global, string or xref anywhere to see its data here. Hex shows the raw bytes.").color(p.muted));
            return;
        }
    };
    let ib = md.image_base;
    let font = mono(ui.ctx());
    let cw = super::theme::char_w(ui.ctx(), &font);
    let rh = ui.text_style_height(&egui::TextStyle::Monospace) + 3.0;
    let stride = rh + ui.spacing().item_spacing.y;
    let rows = &doc.rows;
    let n = rows.len() + 2; // a sentinel row above and below: "more data" (read on scroll / click)
    let can_up = ls.lo > 0;
    let can_down = ls.hi < md.image_size;
    let inspector_h = 92.0;
    let view_h = (ui.available_height() - inspector_h).max(rh * 4.0);
    let mut area = egui::ScrollArea::vertical().id_salt("data_listing").auto_shrink([false, false]).max_height(view_h);
    if let Some((rva, at_top)) = ls.scroll_to.take() {
        if let Some(i) = row_of(rows, rva) {
            let y = (i + 1) as f32 * stride;
            area = area.vertical_scroll_offset(if at_top { y } else { (y - view_h / 3.0).max(0.0) });
        }
    }
    let focus_row = row_of(rows, ls.focus).filter(|i| rows[*i].rva + rows[*i].len as u64 > ls.focus);
    let mut grow: Option<bool> = None;
    let out = area.show_rows(ui, rh, n, |ui, range| {
        let width = ui.available_width().max(C_VALUE * cw + 200.0);
        if let Some(r) = range.clone().find(|k| *k >= 1 && *k <= rows.len()) {
            ls.top_rva = rows[r - 1].rva;
        }
        for k in range {
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, rh), Sense::click());
            let y = rect.center().y;
            let x = |c: f32| rect.left() + 4.0 + c * cw;
            if k == 0 || k == n - 1 {
                let up = k == 0;
                let more = if up { can_up } else { can_down };
                let t = match (more, up) {
                    (true, true) => "-- earlier data: scroll up or click to read more --",
                    (true, false) => "-- later data: scroll down or click to read more --",
                    (false, true) => "-- start of the image --",
                    (false, false) => "-- end of the image --",
                };
                ui.painter().text(egui::pos2(x(0.0), y), Align2::LEFT_CENTER, t, font.clone(), p.muted);
                if more && (resp.clicked() || resp.rect.intersects(ui.clip_rect())) {
                    grow = Some(up);
                    if resp.clicked() { ls.prev_offset = -1.0; } // a click always reads
                }
                continue;
            }
            let i = k - 1;
            let r = &rows[i];
            let sel = ls.sel.map(|s| s >= r.rva && s < r.rva + r.len as u64).unwrap_or(false);
            if Some(i) == focus_row {
                ui.painter().rect_filled(rect, 2.0, p.link1);
            }
            if sel {
                ui.painter().rect_filled(rect, 2.0, p.sel_text);
            } else if resp.hovered() {
                ui.painter().rect_filled(rect, 2.0, p.hover_bg);
            }
            if r.xrefs > 0 || r.label.is_some() {
                // a table / item start: a thin rule above it, like Ghidra's label lines
                ui.painter().hline(rect.x_range(), rect.top(), egui::Stroke::new(1.0_f32, p.muted.gamma_multiply(0.25)));
            }
            let sec = if r.section.is_empty() { String::new() } else { format!("{}:", r.section) };
            let ar = ui.painter().text(egui::pos2(x(0.0), y), Align2::LEFT_CENTER, &sec, font.clone(), p.muted);
            ui.painter().text(egui::pos2(ar.right(), y), Align2::LEFT_CENTER, format!("{:X}", ib + r.rva), font.clone(), p.addr);
            ui.painter().text(egui::pos2(x(C_BYTES), y), Align2::LEFT_CENTER, &r.bytes, font.clone(), p.addr.gamma_multiply(0.8));
            if r.xrefs > 0 {
                let xr = ui.painter().text(egui::pos2(x(C_XREF), y), Align2::LEFT_CENTER, format!("XREF[{}]", r.xrefs), font.clone(), p.comment);
                let hit = ui.interact(xr, ui.id().with(("xref", r.rva)), Sense::click()).on_hover_text("List every place that refers to this").on_hover_cursor(egui::CursorIcon::PointingHand);
                if hit.hovered() { ui.painter().hline(xr.x_range(), xr.bottom() - 1.0, egui::Stroke::new(1.0_f32, p.comment)); }
                if hit.clicked() { ls.sel = Some(r.rva); acts.push(Action::ShowXrefs(query_of(r, ib))); }
            }
            if let Some(lab) = &r.label {
                let t: String = if lab.chars().count() > LABEL_W { lab.chars().take(LABEL_W - 2).collect::<String>() + ".." } else { lab.clone() };
                let lr = ui.painter().text(egui::pos2(x(C_LABEL), y), Align2::LEFT_CENTER, t, font.clone(), p.global);
                if lab.chars().count() > LABEL_W && ui.rect_contains_pointer(lr) {
                    egui::show_tooltip_at_pointer(ui.ctx(), ui.layer_id(), ui.id().with(("lab", i)), |ui| { ui.label(lab); });
                }
            }
            ui.painter().text(egui::pos2(x(C_MNEM), y), Align2::LEFT_CENTER, r.mnem, font.clone(), p.keyword);
            let vcol = match r.kind {
                RowKind::Ptr | RowKind::Rva32 => if r.target.map(|t| md.containing(t).is_some()).unwrap_or(false) { p.func } else { p.global },
                RowKind::Str => p.string,
                RowKind::Zeros | RowKind::Align => p.muted,
                _ => p.number,
            };
            let vr = ui.painter().text(egui::pos2(x(C_VALUE), y), Align2::LEFT_CENTER, &r.value, font.clone(), vcol);
            if let Some(t) = r.target {
                let hit = ui.interact(vr, ui.id().with(("tgt", r.rva)), Sense::click()).on_hover_text(format!("0x{:X}: click to open", ib + t));
                if hit.hovered() {
                    ui.painter().hline(vr.x_range(), vr.bottom() - 1.0, egui::Stroke::new(1.0_f32, vcol));
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if hit.clicked() {
                    acts.push(Action::GotoAddr(t));
                }
            }
            if !r.comment.is_empty() {
                ui.painter().text(egui::pos2(vr.right() + 2.0 * cw, y), Align2::LEFT_CENTER, format!("; {}", r.comment), font.clone(), p.comment);
            }
            if resp.clicked() || resp.secondary_clicked() {
                ls.sel = Some(r.rva);
            }
            if resp.double_clicked() {
                if let Some(t) = r.target { acts.push(Action::GotoAddr(t)); }
            }
            resp.context_menu(|ui| row_menu(ui, r, ib, acts));
        }
    });
    // read more only when the user moved the view onto an edge (not because the window is small)
    let off = out.state.offset.y;
    if let Some(up) = grow {
        if (off - ls.prev_offset).abs() > 0.5 && !ls.doc.is_loading() {
            acts.push(Action::GrowListing(up));
        }
    }
    ls.prev_offset = off;
    ui.separator();
    match ls.sel.and_then(|s| (s >= doc.base && s < doc.base + doc.bytes.len() as u64).then(|| (s - doc.base) as usize)) {
        Some(i) => super::hex::inspector(ui, &doc.bytes, Some(i), doc.base, ib, acts),
        None => { ui.label(RichText::new("Click a row to see its bytes as numbers and a pointer; right-click for xrefs and copy.").color(p.muted)); }
    }
}

fn query_of(r: &Row, ib: u64) -> XrefQuery { XrefQuery::Addr(r.rva, r.label.clone().unwrap_or_else(|| format!("0x{:X}", ib + r.rva))) }

/// What the xrefs key means in the data view: the clicked row (else the one navigated to), or the byte at the cursor.
pub fn query_at_cursor(l: &crate::app::core::Loaded) -> Option<XrefQuery> {
    let (h, ib) = (&l.extra.hex, l.md.image_base);
    if h.view == DataView::Hex { let a = h.base + h.cursor? as u64; return Some(XrefQuery::Addr(a, format!("0x{:X}", ib + a))); }
    let rows = &h.listing.doc.ready()?.rows;
    Some(query_of(&rows[row_of(rows, h.listing.sel.unwrap_or(h.listing.focus))?], ib))
}

fn row_menu(ui: &mut Ui, r: &Row, ib: u64, acts: &mut Vec<Action>) {
    let q = query_of(r, ib);
    if ui.button(format!("Xrefs to {}", q.title())).clicked() {
        acts.push(Action::ShowXrefs(q));
        ui.close_menu();
    }
    if let Some(t) = r.target {
        if ui.button(format!("Go to {}", r.value)).clicked() {
            acts.push(Action::GotoAddr(t));
            ui.close_menu();
        }
    }
    if ui.button("Show in hex").clicked() {
        acts.push(Action::SetDataView(DataView::Hex));
        ui.close_menu();
    }
    ui.separator();
    let line = format!("{:X}  {:<24} {} {}{}", ib + r.rva, r.bytes, r.mnem, r.value, if r.comment.is_empty() { String::new() } else { format!(" ; {}", r.comment) });
    for (label, t) in [("Copy address (VA)", format!("0x{:X}", ib + r.rva)), ("Copy address (RVA)", format!("0x{:X}", r.rva)), ("Copy value", r.value.clone()), ("Copy row", line)] {
        if ui.button(label).clicked() {
            acts.push(Action::CopyLabeled(t, label.trim_start_matches("Copy ").to_string()));
            ui.close_menu();
        }
    }
}
