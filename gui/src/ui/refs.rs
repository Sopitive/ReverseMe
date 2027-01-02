//! The References panel (app/refs.rs): a tab for each thing asked about, and its places. A click goes there; the list stays.
use super::theme::{char_w, mono, pal};
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::refs::{go, group, step};
use crate::app::slot::Slot;
use crate::model::xrefs::{place, XrefQuery};
use egui::{pos2, vec2, Align2, RichText, Sense, Ui};

fn cut(s: &str, n: usize) -> String { if s.chars().count() > n { s.chars().take(n - 1).collect::<String>() + "\u{2026}" } else { s.into() } }

pub fn show(ui: &mut Ui, l: &mut Loaded, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let md = l.md.clone();
    if l.extra.refs.lists.is_empty() {
        ui.label(RichText::new("Nothing asked yet. Right-click a name, a string or a data row and choose Xrefs, or point at it and press the xrefs key. Each answer stays here until you close it.").color(p.muted));
        return;
    }
    let refs = &mut l.extra.refs;
    let (mut close, mut close_all) = (None, false);
    egui::ScrollArea::horizontal().id_salt("ref-lists").show(ui, |ui| ui.horizontal(|ui| {
        for (i, d) in refs.lists.iter().enumerate() {
            let r = ui.selectable_label(i == refs.active, cut(&d.query.title(), 28)).on_hover_text(match &d.query {
                XrefQuery::Addr(a, n) => format!("Xrefs to {n} at {}", md.va(*a)),
                XrefQuery::Local(f, n) => format!("Uses of {n} in {}", md.name_of(*f)),
            });
            if r.clicked() { refs.active = i; refs.reveal = true; }
            if r.middle_clicked() || ui.small_button("\u{d7}").on_hover_text("Close this list").clicked() { close = Some(i); }
            ui.add_space(4.0);
        }
        if refs.lists.len() > 1 && ui.small_button("Close all").clicked() { close_all = true; }
    }));
    if close_all { while !refs.lists.is_empty() { refs.close(0); } }
    if let Some(i) = close { refs.close(i); }
    let reveal = std::mem::take(&mut refs.reveal);
    let Some(d) = refs.current() else { return };
    ui.separator();

    let (mut jump, mut next) = (None, None);
    ui.horizontal_wrapped(|ui| {
        match &d.query {
            XrefQuery::Addr(a, n) => if ui.link(RichText::new(cut(n, 60)).strong()).on_hover_text(format!("Go to {} itself", md.va(*a))).clicked() { acts.push(Action::GotoAddr(*a)); },
            XrefQuery::Local(f, n) => if ui.link(RichText::new(format!("{n} in {}", cut(&md.name_of(*f), 40))).strong()).on_hover_text("Go to the function").clicked() { acts.push(Action::Goto(*f)); },
        }
        if let Slot::Ready(rows) = &d.rows {
            let mut groups: Vec<(&'static str, usize)> = vec![];
            for x in rows { let g = group(&x.kind); match groups.iter_mut().find(|e| e.0 == g) { Some(e) => e.1 += 1, None => groups.push((g, 1)) } }
            if ui.selectable_label(d.only.is_none(), format!("All {}", rows.len())).clicked() { d.only = None; }
            if groups.len() > 1 { for (g, n) in groups { if ui.selectable_label(d.only == Some(g), format!("{g} {n}")).clicked() { d.only = if d.only == Some(g) { None } else { Some(g) }; } } }
            let f = ui.add(egui::TextEdit::singleline(&mut d.filter).desired_width(170.0).hint_text("Filter..."));
            if f.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { next = Some(false); }
            if ui.small_button("Previous").on_hover_text("Shift+F4").clicked() { next = Some(true); }
            if ui.small_button("Next").on_hover_text("F4").clicked() { next = Some(false); }
        }
        if !d.rows.is_loading() && ui.small_button("Reload").clicked() { acts.push(Action::ReloadXrefs(d.query.clone())); }
    });
    match &d.rows {
        Slot::Loading { .. } | Slot::Empty => { ui.spinner(); }
        Slot::Failed(e) => { ui.colored_label(p.bad, e.report()); }
        Slot::Ready(rows) if rows.is_empty() => {
            ui.label(RichText::new("No references found. A function reached only through a pointer computed at run time, or data read through a register, has none here: try Calls, or `reach`.").color(p.muted));
        }
        Slot::Ready(rows) => {
            let shown = d.shown();
            let (font, rh) = (mono(ui.ctx()), ui.text_style_height(&egui::TextStyle::Monospace) + 3.0);
            let cw = char_w(ui.ctx(), &font);
            let stride = rh + ui.spacing().item_spacing.y;
            let mut area = egui::ScrollArea::both().id_salt(("ref-rows", d.query.title())).auto_shrink([false, false]);
            if let Some(i) = d.sel.filter(|_| reveal).and_then(|s| shown.iter().position(|x| *x == s)) {
                area = area.vertical_scroll_offset((i as f32 * stride - ui.available_height() / 3.0).max(0.0));
            }
            area.show_rows(ui, rh, shown.len(), |ui, range| for i in range {
                let (k, x) = (shown[i], &rows[shown[i]]);
                // a name given since the list was made shows too
                let mut named = x.clone();
                if let Some(f) = x.func_rva.and_then(|f| md.find(f)) { named.func = f.name.clone(); }
                let at = match x.line { Some(n) => format!("line {}", n + 1), None => md.va(x.at) };
                let site = if x.line.is_some() || named.func.is_empty() { String::new() } else { place(&named, |a| md.va(a)) };
                let width = ui.available_width().max((70 + x.text.chars().count()) as f32 * cw);
                let (rect, r) = ui.allocate_exact_size(vec2(width, rh), Sense::click());
                if d.sel == Some(k) { ui.painter().rect_filled(rect, 2.0, p.sel_bg); } else if r.hovered() { ui.painter().rect_filled(rect, 2.0, p.hover_bg); }
                let gone = d.seen.contains(&k) && d.sel != Some(k);
                let col = |c: egui::Color32| if gone { p.muted } else { c };
                for (c, s, color) in [(0, x.kind.as_str(), p.keyword), (14, at.as_str(), p.addr), (28, &cut(&site, 38), p.func), (68, x.text.as_str(), p.text)] {
                    ui.painter().text(pos2(rect.left() + 4.0 + c as f32 * cw, rect.center().y), Align2::LEFT_CENTER, s, font.clone(), col(color));
                }
                let r = r.on_hover_cursor(egui::CursorIcon::PointingHand);
                if r.clicked() { jump = Some(k); }
                r.context_menu(|ui| {
                    if let Some(f) = x.func_rva.filter(|f| md.find(*f).is_some()) {
                        if ui.button("Open to the side").clicked() { acts.push(Action::OpenBeside(x.at)); ui.close_menu(); }
                        if ui.button(format!("Xrefs to {}", cut(&named.func, 40))).clicked() { acts.push(Action::ShowXrefs(XrefQuery::Addr(f, named.func.clone()))); ui.close_menu(); }
                    }
                    if ui.button("Copy row").clicked() { acts.push(Action::CopyLabeled(format!("{}\t{at}\t{site}\t{}", x.kind, x.text), "row".into())); ui.close_menu(); }
                });
            });
        }
    }
    if let Some(k) = jump { go(l, k, acts); }
    if let Some(back) = next { step(l, back, acts); }
}
