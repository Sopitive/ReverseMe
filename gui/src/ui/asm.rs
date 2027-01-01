//! Disassembly: the same character grid is painted, selected and copied; double-click follows a target.
use super::asm_draw as ad;
use super::seltext::{self, Geom};
use super::seltext_paint as sp;
use super::theme::{mono, pal};
use crate::app::action::Action;
use crate::app::core::{DecompDoc, DisasmDoc, FnState, Pane};
use crate::app::seldocs::AsmSel;
use crate::model::disasm::{Insn, Item};
use crate::model::linemap::Emph;
use crate::model::textsel::{Pos, SelDoc};
use crate::model::ModuleData;
use egui::{Rect, Sense, Ui, Vec2};

pub fn show(ui: &mut Ui, md: &ModuleData, doc: &DisasmDoc, _dec: Option<&DecompDoc>, st: &mut FnState, fn_rva: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let font = mono(ui.ctx());
    let cw = super::theme::char_w(ui.ctx(), &font);
    let rh = ui.text_style_height(&egui::TextStyle::Monospace) + 3.0;
    let gut = doc.d.lanes.max(2) as f32 * 9.0 + 10.0;
    st.bytes_on = st.bytes_pref.unwrap_or(ui.available_width() > 760.0);
    let sd = AsmSel::new(doc, md, st.bytes_on);
    let n = doc.d.items.len();
    let rows: Vec<usize> = (0..n).collect();
    let width = gut + 80.0 * cw;
    let area = egui::ScrollArea::both().id_salt(("asm-scroll", fn_rva)).auto_shrink([false, false]).drag_to_scroll(false);
    let want = st.link.scroll_asm.take().map(|l| (l, false));
    let area = st.asm_view.apply(area, ui.id().with(fn_rva), rh, cw, ui.available_size() - Vec2::new(gut, 0.0), want);
    let page = ((ui.available_height() / rh) as usize).saturating_sub(2).max(1);
    let sid = ui.id().with("asm-seltext");
    let mut moved = false;
    if st.focus == Pane::Asm && !seltext::typing(ui.ctx()) {
        let k = sp::keys(ui.ctx(), &mut st.asm_sel, &sd, page);
        moved = k.moved && !k.select_all;
    }
    let mut hover_item = None;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let out = area.show_rows(ui, rh, n, |ui, range| {
            ui.set_min_width(width);
            let left = ui.cursor().left();
            let top0 = ui.cursor().top();
            let x0 = left + gut;
            let sresp = seltext::claim(ui, sid, ui.clip_rect());
            let g = Geom { rows: &rows, vis: range.clone(), top: top0, rh, x0, cw };
            let out = seltext::process(ui, &sresp, sid, &mut st.asm_sel, &sd, &g);
            seltext::publish(ui, "asm", &g, ui.clip_rect());
            if let Some(pr) = out.press {
                st.focus = Pane::Asm;
                if pr.count == 2 && !pr.alt && !pr.ctrl && follow_zone(&sd, pr.cell) {
                    follow_item(doc, md, pr.cell.line, st, acts);
                }
            }
            if let Some(c) = out.ctrl_clicked {
                st.focus = Pane::Asm;
                if follow_zone(&sd, c) {
                    follow_item(doc, md, c.line, st, acts);
                }
            }
            if let Some(c) = out.clicked {
                st.sel_item = Some(c.line);
            }
            hover_item = out.hover.map(|c| c.line);
            let num_t = out.hover.and_then(|c| match doc.d.items.get(c.line) { Some(Item::Insn(x)) => crate::model::numfmt::asm_target(&sd.row(c.line), x.rva, c.col), _ => None });
            ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new(crate::app::numfmt::NUM_KEY_ASM), num_t));
            if let Some(c) = out.hover {
                ui.ctx().set_cursor_icon(if follow_zone(&sd, c) && ui.input(|i| i.modifiers.command) { egui::CursorIcon::PointingHand } else { egui::CursorIcon::Text });
            }
            let hot = st.asm_sel.caret_line();
            for r in range.clone() {
                let i = rows[r];
                let (rect, _) = ui.allocate_exact_size(Vec2::new(width.max(ui.available_width()), rh), Sense::hover());
                row_bg(ui, &p, st, i, rect, matches!(doc.d.items.get(i), Some(Item::Head(_))));
                let row = sd.row(i);
                if let Some(h) = &st.hits { sp::paint_hits(ui, crate::model::findtext::on_line(&h.asm, i), rect, x0, cw, p.warn); }
                sp::paint_row(ui, &st.asm_sel, i, row.text.chars().count(), rect, x0, cw, p.sel_text);
                ad::paint_row(ui, &p, &font, &row, x0, cw, rect.center().y);
                if let Some(Item::Insn(x)) = doc.d.items.get(i) {
                    let mut col = row.text.chars().count() + 2;
                    if let Some(pt) = crate::app::patches::covering(&md.patches, x.rva) {
                        ui.painter().rect_filled(egui::Rect::from_min_size(rect.min, Vec2::new(3.0, rect.height())), 0.0, p.warn);
                        let t = if pt.rva == x.rva { format!("patched: {}", if pt.kind == "bytes" { pt.new.clone() } else { pt.new_asm.clone() }) } else { "(patched)".to_string() };
                        ui.painter().text(egui::Pos2::new(x0 + col as f32 * cw, rect.center().y), egui::Align2::LEFT_CENTER, &t, font.clone(), p.warn);
                        col += t.chars().count() + 2;
                    }
                    if let Some(c) = md.comments.get(&x.rva) {
                        ui.painter().text(egui::Pos2::new(x0 + col as f32 * cw, rect.center().y), egui::Align2::LEFT_CENTER, format!("; {}", c.shown()), font.clone(),
                                          if c.user.is_empty() { p.hint } else { p.accent });
                    }
                }
                sp::paint_caret(ui, &st.asm_sel, i, rect, x0, cw, p.accent);
                if let (Some(c), Some(Item::Insn(x))) = (out.hover.filter(|c| c.line == i), doc.d.items.get(i)) {
                    if let (Some(t), Some(va)) = (row.target, x.target_va) {
                        if c.col >= t.0 && c.col < t.0 + t.1 && !seltext::quiet(ui.ctx()) {
                            let tip = target_tip(md, x, va);
                            egui::show_tooltip_at_pointer(ui.ctx(), ui.layer_id(), sresp.id.with(("t", i)), |ui| {
                                ui.set_max_width(460.0);
                                ui.label(tip);
                            });
                        }
                    }
                }
            }
            ad::draw_arrows(ui, &p, &doc.d.arrows, range.start, range.end, top0, rh, left, gut, hot);
            let menu_cell = out.menu_pos;
            sresp.context_menu(|ui| super::asm_menu::show(ui, md, doc, st, menu_cell, acts));
        });
        st.asm_view.keep(out.state.offset, rh);
    });
    st.link.hover_asm_item = hover_item;
    if moved {
        if let Some(l) = st.asm_sel.caret_line() {
            if !st.asm_view.shows(l) {
                st.link.scroll_asm = Some(l);
            }
            st.sel_item = Some(l);
        }
    }
    if !ui.input(|i| i.pointer.any_down()) {
        if let Some(to) = crate::app::nearby::entered(st, doc, md, fn_rva) {
            acts.push(Action::EnterFn(fn_rva, to));
        } else if let Some(up) = crate::app::nearby::wanted(st, doc) {
            acts.push(Action::GrowAsm(fn_rva, up));
        }
    }
    if let crate::app::slot::Slot::Failed(e) = &st.grown {
        let r = ui.min_rect();
        ui.painter().text(r.left_bottom() + Vec2::new(6.0, -14.0), egui::Align2::LEFT_BOTTOM, format!("The functions around this one could not be read: {}", e.message), egui::FontId::proportional(12.0), p.warn);
    }
}

/// What the hovered branch / call target is, so you can read it without following the jump.
fn target_tip(md: &ModuleData, x: &Insn, va: u64) -> String {
    if x.is_branch && x.local_to.is_some() {
        return "Jumps within this function\nDouble-click or Ctrl+click to follow".into();
    }
    let rva = va.wrapping_sub(md.image_base);
    match md.find(rva) {
        Some(f) => format!(
            "{}\n{} bytes, called from {} place(s){}\nDouble-click or Ctrl+click to open  -  N to rename",
            f.name, f.size, f.fan_in,
            if f.is_lib() { format!("\nLibrary code ({})", md.lib_name(f)) } else { String::new() }
        ),
        None => format!("{}\nDouble-click or Ctrl+click to look at this address", md.va(rva)),
    }
}

fn row_bg(ui: &Ui, p: &super::theme::Pal, st: &FnState, i: usize, rect: Rect, head: bool) {
    if head {
        ui.painter().rect_filled(rect, 0.0, p.hover_bg.gamma_multiply(0.6));
        ui.painter().hline(rect.x_range(), rect.top(), egui::Stroke::new(1.0, p.border));
    }
    if let Some(e) = st.link.asm_items.get(&i) {
        ui.painter().rect_filled(rect, 0.0, if *e == Emph::Primary { p.link1 } else { p.link2 });
    } else if let Some(e) = st.link.preview_asm.get(&i) {
        ui.painter().rect_filled(rect, 0.0, if *e == Emph::Primary { p.link2 } else { p.link2.gamma_multiply(0.5) });
    }
    if st.asm_sel.caret_line() == Some(i) && st.asm_sel.is_empty() {
        ui.painter().rect_filled(rect, 0.0, p.hover_bg);
    }
}

/// True when the cell is on the target operand or the `; name` of a direct branch / call.
fn follow_zone(sd: &AsmSel, c: Pos) -> bool {
    let Some(Item::Insn(x)) = sd.doc.d.items.get(c.line) else { return false };
    if x.target_va.is_none() {
        return false;
    }
    let row = sd.row(c.line);
    let in_t = row.target.map(|t| c.col >= t.0 && c.col < t.0 + t.1).unwrap_or(false);
    let in_c = row.segs.iter().any(|s| s.2 == crate::model::asmrow::Seg::Comment && c.col >= s.0 && c.col < s.0 + s.1);
    in_t || in_c
}

fn follow_item(doc: &DisasmDoc, md: &ModuleData, i: usize, st: &mut FnState, acts: &mut Vec<Action>) {
    if let Some(Item::Insn(x)) = doc.d.items.get(i) {
        follow(x, md, st, acts);
    }
}

pub fn follow(x: &Insn, md: &ModuleData, st: &mut FnState, acts: &mut Vec<Action>) {
    let Some(va) = x.target_va else { return };
    if let (Some(t), true) = (x.local_to, x.is_branch) {
        // a jump inside this function: move the caret there (history only records function changes)
        st.asm_sel.press(&NoDoc, Pos::new(t, 0), 1, false);
        st.sel_item = Some(t);
        st.link.scroll_asm = Some(t);
    } else {
        acts.push(Action::GotoAddr(va.wrapping_sub(md.image_base)));
    }
}

/// A document that accepts any position (used to place a caret without building the rows).
struct NoDoc;
impl SelDoc for NoDoc {
    fn line_count(&self) -> usize {
        usize::MAX / 2
    }
    fn line(&self, _: usize) -> std::borrow::Cow<'_, str> {
        std::borrow::Cow::Borrowed("")
    }
    fn line_len(&self, _: usize) -> usize {
        0
    }
}
