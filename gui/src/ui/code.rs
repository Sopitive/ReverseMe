//! Decompiled pseudo-C: syntax colours, real text selection, double-click / Ctrl+click to follow, folding, line map.
use super::code_draw::{self as cd, Metrics};
use super::seltext::{self, Geom};
use super::seltext_paint as sp;
use super::theme::{mono, pal};
use crate::app::action::Action;
use crate::app::core::{DecompDoc, FnState, Pane};
use crate::app::seldocs::CodeSel;
use crate::model::lex::Kind;
use crate::model::linemap::Emph;
use crate::model::textsel::SelDoc;
use crate::model::ModuleData;
use egui::{Pos2, Rect, Sense, Ui, Vec2};

pub const HOVER_KEY: &str = "hover_target";
/// What Set type (Y) would change: the typeable token under the pointer, else the one at the caret.
pub const TYPE_KEY: &str = "hover_type_target";
/// What Xrefs to (X) lists: the token under the pointer, else the one at the caret.
pub const XREF_KEY: &str = "hover_xref_query";

pub fn show(ui: &mut Ui, md: &ModuleData, doc: &DecompDoc, st: &mut FnState, fn_rva: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let font = mono(ui.ctx());
    let cw = super::theme::char_w(ui.ctx(), &font);
    let rh = ui.text_style_height(&egui::TextStyle::Monospace) + 3.0;
    let line_cmts = line_comments(md, doc, fn_rva);
    let digits = doc.lines.len().to_string().len().max(3);
    let m = Metrics { cw, rh, gutter: digits as f32 * cw + 38.0 };
    let sd = CodeSel::new(doc, st.show_hints, &st.collapsed);
    let rows: Vec<usize> = sd.rows();
    let total_w = m.gutter + (doc.max_cols as f32 + 4.0) * cw;
    // Per-function scroll id: egui remembers each function's scroll offset on its own, so navigating back to
    // a function (Back / a return from a call) restores where you were instead of resetting to the top. An
    // explicit target (scroll_to_line / a linked jump, below) still overrides it for that frame.
    let mut area = egui::ScrollArea::both().id_salt(("code-scroll", fn_rva)).auto_shrink([false, false]).drag_to_scroll(false);
    let want = st.scroll_to_line.take().map(|l| (l, true)).or_else(|| st.link.scroll_code.take().map(|l| (l, false)));
    let (vis0, vis1) = st.link.vis_code;
    if let Some((line, force)) = want {
        let r = rows.iter().position(|&x| x >= line).unwrap_or(0);
        if force || r < vis0 + 1 || r + 2 > vis1 {
            area = area.vertical_scroll_offset((r as f32 * rh - ui.available_height() / 3.0).max(0.0));
        }
    }
    let page = ((ui.available_height() / rh) as usize).saturating_sub(2).max(1);
    let hover_id = egui::Id::new(HOVER_KEY);
    let mut hover_target: Option<u64> = None;
    let mut type_target: Option<crate::model::settype::TypeTarget> = None;
    let mut xref_q: Option<crate::model::xrefs::XrefQuery> = None;
    let mut num_t: Option<crate::app::numfmt::NumTarget> = None;
    let sid = ui.id().with("code-seltext");
    let has_focus = st.focus == Pane::Code && !seltext::typing(ui.ctx());
    let mut moved = false;
    if has_focus {
        let k = sp::keys(ui.ctx(), &mut st.code_sel, &sd, page);
        moved = k.moved && !k.select_all;
    }
    let caret_row = st.code_sel.caret_line().and_then(|l| rows.iter().position(|&x| x == l));
    let mut hover_line: Option<usize> = None;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        area.show_rows(ui, rh, rows.len(), |ui, range| {
            ui.set_min_width(total_w);
            let left = ui.cursor().left();
            let top0 = ui.cursor().top();
            let x0 = m.x0(left);
            let sresp = seltext::claim(ui, sid, ui.clip_rect());
            st.link.vis_code = (range.start, range.end);
            let g = Geom { rows: &rows, vis: range.clone(), top: top0, rh, x0, cw };
            let out = seltext::process(ui, &sresp, sid, &mut st.code_sel, &sd, &g);
            seltext::publish(ui, "code", &g, ui.clip_rect());
            if let Some(pr) = out.press {
                st.focus = Pane::Code;
                if pr.count == 2 && !pr.alt && !pr.ctrl {
                    if let Some(tg) = token_target(doc, pr.cell) {
                        acts.push(Action::Goto(tg));
                    }
                }
            }
            if let Some(c) = out.ctrl_clicked {
                st.focus = Pane::Code;
                if let Some(tg) = token_target(doc, c) {
                    acts.push(Action::Goto(tg));
                }
            }
            if let Some(c) = out.clicked {
                click(st, doc, c);
            }
            let hov_tok = out.hover.and_then(|c| doc.lines.get(c.line).and_then(|l| cd::token_at_col(l, c.col)).map(|t| (c.line, t)));
            hover_line = out.hover.map(|c| c.line);
            let ctrl = ui.input(|i| i.modifiers.command);
            for r in range.clone() {
                let li = rows[r];
                let (rect, _) = ui.allocate_exact_size(Vec2::new(total_w.max(ui.available_width()), rh), Sense::hover());
                row_bg(ui, &p, st, li, rect);
                let line = &doc.lines[li];
                sp::paint_row(ui, &st.code_sel, li, sd.line_len(li), rect, x0, cw, p.sel_text);
                let mk = cd::marker(ui, &p, doc, li, rect);
                cd::number_and_fold(ui, &p, &m, doc, st, li, rect);
                let hov = hov_tok.filter(|h| h.0 == li).map(|h| h.1);
                cd::draw_tokens(ui, &p, &font, &m, line, st, x0, rect, hov, ctrl);
                if let Some((t, mine)) = line_cmts.get(&li) {
                    let col = sd.line_len(li) + 2;
                    ui.painter().text(egui::Pos2::new(x0 + col as f32 * cw, rect.center().y), egui::Align2::LEFT_CENTER, format!("// {t}"), font.clone(), if *mine { p.accent } else { p.hint });
                }
                sp::paint_caret(ui, &st.code_sel, li, rect, x0, cw, p.accent);
                if let (Some(mr), Some(pp)) = (mk, ui.input(|i| i.pointer.latest_pos())) {
                    if mr.contains(pp) && !seltext::quiet(ui.ctx()) {
                        egui::show_tooltip_at_pointer(ui.ctx(), ui.layer_id(), sresp.id.with(("mk", li)), |ui| {
                            ui.set_max_width(420.0);
                            ui.label(cd::marker_tip(doc, li));
                        });
                    }
                }
            }
            if let Some((li, ti)) = hov_tok {
                type_target = crate::model::settype::target_at(doc, fn_rva, li, ti, |r| md.find(r).is_some());
                xref_q = crate::model::xrefs::query_at(doc, fn_rva, li, ti);
                num_t = crate::model::numfmt::c_target(doc, li, ti);
                let line = &doc.lines[li];
                let t = &line.toks[ti];
                if let Some(tg) = t.target {
                    hover_target = Some(tg);
                    ui.ctx().set_cursor_icon(if ctrl { egui::CursorIcon::PointingHand } else { egui::CursorIcon::Text });
                } else {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::Text);
                }
                if !seltext::quiet(ui.ctx()) {
                    tooltip(ui, md, &sresp, line, ti);
                }
            } else if out.hover.is_some() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::Text);
            }
            let menu_cell = out.menu_pos;
            sresp.context_menu(|ui| super::code_menu::show(ui, md, doc, st, fn_rva, menu_cell, acts));
        });
    });
    st.link.hover_code_line = hover_line;
    if moved {
        if let Some(cr) = caret_row.or_else(|| st.code_sel.caret_line().and_then(|l| rows.iter().position(|&x| x == l))) {
            let (a, b) = st.link.vis_code;
            if cr < a + 1 || cr + 2 > b {
                st.scroll_to_line = st.code_sel.caret_line();
            }
        }
    }
    ui.ctx().data_mut(|d| d.insert_temp(hover_id, hover_target));
    if type_target.is_none() && st.code_sel.active {
        let c = st.code_sel.head;
        if let Some(ti) = doc.lines.get(c.line).and_then(|l| cd::token_at_col(l, c.col)) {
            type_target = crate::model::settype::target_at(doc, fn_rva, c.line, ti, |r| md.find(r).is_some());
        }
    }
    if xref_q.is_none() && st.code_sel.active {
        let c = st.code_sel.head;
        if let Some(ti) = doc.lines.get(c.line).and_then(|l| cd::token_at_col(l, c.col)) { xref_q = crate::model::xrefs::query_at(doc, fn_rva, c.line, ti); }
    }
    ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new(XREF_KEY), xref_q));
    ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new(crate::app::numfmt::NUM_KEY_C), num_t));
    ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new(TYPE_KEY), type_target));
}

fn token_target(doc: &DecompDoc, c: crate::model::textsel::Pos) -> Option<u64> {
    let line = doc.lines.get(c.line)?;
    let t = &line.toks[cd::token_at_col(line, c.col)?];
    matches!(t.kind, Kind::Func | Kind::LibFunc | Kind::Global | Kind::Number).then_some(t.target).flatten()
}

fn row_bg(ui: &Ui, p: &super::theme::Pal, st: &FnState, li: usize, rect: Rect) {
    if let Some(e) = st.link.code_lines.get(&li) {
        ui.painter().rect_filled(rect, 0.0, if *e == Emph::Primary { p.link1 } else { p.link2 });
    } else if let Some(e) = st.link.preview_code.get(&li) {
        ui.painter().rect_filled(rect, 0.0, if *e == Emph::Primary { p.link2 } else { p.link2.gamma_multiply(0.5) });
    }
    if st.code_sel.caret_line() == Some(li) && st.code_sel.is_empty() {
        ui.painter().rect_filled(rect, 0.0, p.hover_bg);
    }
}

fn click(st: &mut FnState, doc: &DecompDoc, c: crate::model::textsel::Pos) {
    st.sel_line = Some(c.line);
    if let Some(line) = doc.lines.get(c.line) {
        if let Some(ti) = cd::token_at_col(line, c.col) {
            let t = &line.toks[ti];
            if matches!(t.kind, Kind::Local | Kind::Ident) {
                st.hl_word = if st.hl_word.as_deref() == Some(&t.text) { None } else { Some(t.text.clone()) };
            }
        }
    }
}

fn tooltip(ui: &Ui, md: &ModuleData, resp: &egui::Response, line: &crate::model::lex::Line, ti: usize) {
    let t = &line.toks[ti];
    let text = match (t.kind, t.target) {
        (Kind::Func | Kind::LibFunc, Some(tg)) => md.find(tg).map(|f| format!("{}\n{} bytes, called from {} place(s){}\nDouble-click or Ctrl+click to open  -  N to rename", f.name, f.size, f.fan_in, if f.is_lib() { format!("\nLibrary code ({})", md.lib_name(f)) } else { String::new() })).unwrap_or_else(|| format!("{}\nDouble-click or Ctrl+click to look at this address", md.va(tg))),
        (Kind::Global | Kind::Number, Some(tg)) => format!("Data at {}\nDouble-click or Ctrl+click to see its bytes", md.va(tg)),
        (Kind::Str, _) => t.text.trim_matches(|c| c == '/' || c == '*' || c == ' ').to_string(),
        (Kind::Hint, _) => format!("Decompiler note: {}", t.text),
        (Kind::Local, _) => format!("{}  - local variable or argument\nClick to highlight every use", t.text),
        _ => return,
    };
    egui::show_tooltip_at_pointer(ui.ctx(), ui.layer_id(), resp.id.with(("tip", ti)), |ui| {
        ui.set_max_width(520.0);
        ui.label(text);
    });
}

#[allow(dead_code)]
fn _unused(_: Pos2) {}

/// The comments to show at the end of C lines: each commented address of the function goes to the line the line map
/// gives it (its primary line); several on one line are joined. (text, any of them is yours)
fn line_comments(md: &ModuleData, doc: &DecompDoc, fn_rva: u64) -> std::collections::HashMap<usize, (String, bool)> {
    let mut out: std::collections::HashMap<usize, (String, bool)> = Default::default();
    let Some(lm) = doc.linemap.as_ref() else { return out };
    if md.comments.is_empty() { return out; }
    let hi = md.find(fn_rva).map(|f| fn_rva + (f.size as u64).max(1)).unwrap_or(fn_rva + 1);
    for (a, c) in crate::model::comments::in_range(&md.comments, fn_rva, hi) {
        let Some(e) = lm.rev.get(a) else { continue };
        let slot = out.entry(e.primary).or_default();
        if !slot.0.is_empty() { slot.0 += " | "; }
        slot.0 += &c.shown();
        slot.1 |= !c.user.is_empty();
    }
    out
}
