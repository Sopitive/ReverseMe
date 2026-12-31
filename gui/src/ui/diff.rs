//! The Compare view: version differences between two open modules.
//!
//! Left: the changed-functions list (most changed first) with filters. Right: the selected pair --
//! side-by-side decompiled C with an aligned line diff, callers / callees marked matched / added /
//! removed through the correspondence, shape deltas, and behavioural evidence (rebuild equivalence
//! rows, symeq). A Port window copies A's names onto B with a preview.
use super::theme::{mono, pal, Pal};
use crate::app::action::Action;
use crate::app::diff::*;
use crate::app::slot::Slot;
use crate::model::detail::Related;
use crate::model::diff::*;
use crate::model::ModuleData;
use egui::{Color32, RichText, Sense, Ui};

pub struct Ctx<'a> {
    pub a: Option<&'a ModuleData>,
    pub b: Option<&'a ModuleData>,
    pub mods: Vec<String>,
}

fn badge(ui: &mut Ui, text: &str, fg: Color32, tip: &str) -> egui::Response {
    let bg = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 38);
    let r = egui::Frame::new().fill(bg).stroke(egui::Stroke::new(1.0, fg)).corner_radius(3.0).inner_margin(egui::Margin::symmetric(5, 1))
        .show(ui, |ui| ui.label(RichText::new(text).color(fg).small().strong())).response;
    if tip.is_empty() { r } else { r.on_hover_text(tip) }
}

fn conf_color(p: &Pal, c: Conf) -> Color32 {
    match c { Conf::High => p.good, Conf::Med => p.accent, Conf::Low => p.lib }
}

fn eq_color(p: &Pal, k: EqKind) -> Color32 {
    match k { EqKind::Equivalent => p.good, EqKind::Modulo => p.typ, EqKind::Divergent => p.bad, EqKind::Unknown => p.muted }
}

fn sym_color(p: &Pal, v: SymVerdict) -> Color32 {
    match v { SymVerdict::Equivalent => p.good, SymVerdict::Divergent => p.bad, SymVerdict::Inconclusive => p.lib, SymVerdict::Error => p.muted }
}

fn name_in(md: Option<&ModuleData>, r: u64) -> String {
    md.map(|m| m.name_of(r)).unwrap_or_else(|| crate::util::hex(r))
}

pub fn show(ui: &mut Ui, d: &mut DiffState, cx: &Ctx, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    header(ui, d, cx, &p, acts);
    ui.separator();
    let Some(c) = d.corr.ready().cloned() else {
        empty_state(ui, d, cx, &p, acts);
        return;
    };
    keys(ui, d, acts);
    egui::SidePanel::left("diff_list").resizable(true).default_width(470.0).width_range(300.0..=900.0).show_inside(ui, |ui| list(ui, d, &c, cx, &p, acts));
    egui::CentralPanel::default().show_inside(ui, |ui| detail(ui, d, &c, cx, &p, acts));
    port_window(ui.ctx(), d, &c, cx, &p, acts);
}

fn header(ui: &mut Ui, d: &mut DiffState, cx: &Ctx, p: &Pal, acts: &mut Vec<Action>) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Compare").heading());
        ui.add_space(8.0);
        let mut a = d.a_mod.clone();
        let mut b = d.b_mod.clone();
        ui.label(RichText::new("A (old)").color(p.muted));
        egui::ComboBox::from_id_salt("diff_a").selected_text(&a).show_ui(ui, |ui| { for m in &cx.mods { ui.selectable_value(&mut a, m.clone(), m); } });
        if ui.button("A <-> B").on_hover_text("Swap A and B (port direction follows: A's names go to B)").clicked() { acts.push(Action::Diff(DiffAct::Swap)); }
        ui.label(RichText::new("B (new)").color(p.muted));
        egui::ComboBox::from_id_salt("diff_b").selected_text(&b).show_ui(ui, |ui| { for m in &cx.mods { ui.selectable_value(&mut b, m.clone(), m); } });
        if a != d.a_mod || b != d.b_mod { acts.push(Action::Diff(DiffAct::SetModules(a, b))); }
        ui.separator();
        let ppc = cx.a.is_some_and(crate::app::diff_jobs::is_ppc) || cx.b.is_some_and(crate::app::diff_jobs::is_ppc);
        if ui.add_enabled(!ppc && !d.corr.is_loading(), egui::Button::new("Match with builddiff"))
            .on_hover_text("reverseme builddiff B --a <A file> --b <B file> --json: names, strings, structure, propagation, callee tuples, thunks (x64 builds)")
            .on_disabled_hover_text("builddiff matches x64 builds; for an Xbox 360 .xex load an xmatch file").clicked() {
            acts.push(Action::Diff(DiffAct::RunBuildDiff));
        }
        if ui.add_enabled(!d.corr.is_loading(), egui::Button::new("Load match file...")).on_hover_text("A cross-architecture xmatch JSONL ({a, b, tier, score} per line) or a saved builddiff --json. Its orientation is checked against both modules.").clicked() {
            acts.push(Action::Diff(DiffAct::LoadMatchFile(None)));
        }
        if ui.button("Choose files...").on_hover_text("Compare two other builds: any two files on disk").clicked() {
            acts.push(Action::Diff(DiffAct::ShowSetup));
        }
        if ui.button("Load equivalence results...").on_hover_text("Rebuild equivalence rows (tools/emit/equiv.py JSONL): shown as badges on the pairs of the module they are keyed by").clicked() {
            acts.push(Action::Diff(DiffAct::LoadEquiv(None)));
        }
        if d.corr.is_loading() { ui.spinner(); ui.label(RichText::new("matching...").color(p.muted)); }
    });
    if let Some(c) = d.corr.ready() {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&c.label).strong());
            ui.label(c.summary());
            let a_n = cx.a.map(|m| m.funcs.len()).unwrap_or(c.fn_a);
            let b_n = cx.b.map(|m| m.funcs.len()).unwrap_or(c.fn_b);
            ui.label(RichText::new(format!("A {} fns ({} unmatched), B {} fns ({} unmatched)", a_n, a_n.saturating_sub(c.by_a.len()), b_n, b_n.saturating_sub(c.by_b.len()))).color(p.muted));
            for (t, n) in &c.tiers {
                badge(ui, &format!("{} {}", *t as char, n), p.accent, tier_label(c.kind, *t));
            }
        });
    }
    if !d.note.is_empty() { ui.label(RichText::new(&d.note).color(if d.note.contains("WARNING") { p.bad } else { p.muted }).small()); }
    for (m, s) in &d.equiv {
        ui.label(RichText::new(format!("{} on {}: {}", s.label, m, s.summary())).color(p.muted).small());
    }
    if let Slot::Failed(e) = &d.corr { ui.colored_label(p.bad, format!("Could not match: {}", e.message)); }
}

fn empty_state(ui: &mut Ui, d: &DiffState, cx: &Ctx, p: &Pal, acts: &mut Vec<Action>) {
    ui.add_space(30.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(format!("Compare {}  with  {}", d.a_mod, d.b_mod)).heading());
        ui.add_space(8.0);
        ui.label("First find which function of A is which function of B:");
        ui.add_space(6.0);
        let ppc = cx.a.is_some_and(crate::app::diff_jobs::is_ppc) || cx.b.is_some_and(crate::app::diff_jobs::is_ppc);
        if ppc {
            ui.label(RichText::new("One side is an Xbox 360 (PowerPC) image: builddiff matches x64 builds only. Load the cross-architecture match file that tools/xmatch writes (JSONL rows {a, b, tier, score}).").color(p.muted));
            if ui.button("Load match file...").clicked() { acts.push(Action::Diff(DiffAct::LoadMatchFile(None))); }
        } else {
            if ui.button(RichText::new("Match with builddiff").strong()).clicked() { acts.push(Action::Diff(DiffAct::RunBuildDiff)); }
            ui.label(RichText::new("or").color(p.muted));
            if ui.button("Load match file...").clicked() { acts.push(Action::Diff(DiffAct::LoadMatchFile(None))); }
        }
        if d.corr.is_loading() { ui.add_space(10.0); ui.spinner(); }
    });
}

fn keys(ui: &mut Ui, d: &mut DiffState, acts: &mut Vec<Action>) {
    if super::seltext::typing(ui.ctx()) || ui.ctx().memory(|m| m.any_popup_open()) || d.port.is_some() {
        return;
    }
    use egui::{Key, Modifiers};
    let k = |key| ui.ctx().input_mut(|i| i.consume_key(Modifiers::NONE, key));
    let pos = d.sel.and_then(|s| d.rows.iter().position(|r| *r == s));
    let mv = |d: &mut DiffState, to: usize, acts: &mut Vec<Action>| {
        if let Some(r) = d.rows.get(to).copied() { acts.push(Action::Diff(DiffAct::Select(r))); d.list_scroll_to = Some(to); d.multi.clear(); }
    };
    if k(Key::ArrowDown) { mv(d, pos.map_or(0, |p| p + 1), acts); }
    if k(Key::ArrowUp) { mv(d, pos.map_or(0, |p| p.saturating_sub(1)), acts); }
    if k(Key::CloseBracket) || k(Key::F8) { acts.push(Action::Diff(DiffAct::NextChange(1))); }
    if k(Key::OpenBracket) { acts.push(Action::Diff(DiffAct::NextChange(-1))); }
    if k(Key::P) { acts.push(Action::Diff(DiffAct::BeginPort)); }
    if k(Key::Enter) {
        if let Some((a, b)) = d.sel_pair() {
            if let Some(b) = b { acts.push(Action::Diff(DiffAct::OpenIn(true, b))); } else if let Some(a) = a { acts.push(Action::Diff(DiffAct::OpenIn(false, a))); }
        }
    }
    for (key, t) in [(Key::Num1, DetailTab::Code), (Key::Num2, DetailTab::Calls), (Key::Num3, DetailTab::Shape), (Key::Num4, DetailTab::Evidence)] {
        if k(key) { d.tab = t; }
    }
}

// ------------------------------------------------------------------------------------------- list

fn list(ui: &mut Ui, d: &mut DiffState, c: &Corr, cx: &Ctx, p: &Pal, acts: &mut Vec<Action>) {
    let before = d.filter.clone();
    ui.horizontal_wrapped(|ui| {
        egui::ComboBox::from_id_salt("diff_show").selected_text(d.filter.show.label()).show_ui(ui, |ui| {
            for s in Show::ALL { ui.selectable_value(&mut d.filter.show, s, s.label()).on_hover_text(s.help()); }
        });
        let tier_txt = d.filter.tier.map(|t| format!("tier {}", t as char)).unwrap_or_else(|| "any tier".into());
        egui::ComboBox::from_id_salt("diff_tier").selected_text(tier_txt).show_ui(ui, |ui| {
            ui.selectable_value(&mut d.filter.tier, None, "any tier");
            for (t, n) in &c.tiers { ui.selectable_value(&mut d.filter.tier, Some(*t), format!("{}  {} ({})", *t as char, tier_label(c.kind, *t), n)); }
        });
        ui.checkbox(&mut d.filter.named_a, "named in A").on_hover_text("Only functions that carry a real name on the A side (the ones worth porting)");
    });
    ui.add(egui::TextEdit::singleline(&mut d.filter.text).hint_text("filter: name or address (either side)").desired_width(f32::INFINITY));
    if d.filter != before { d.rows_dirty = true; d.list_scroll_to = Some(0); }
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{} rows", d.rows.len())).color(p.muted));
        if !d.multi.is_empty() { ui.label(RichText::new(format!("{} selected", d.multi.len())).color(p.accent)); }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Port names A -> B...  (P)").on_hover_text("Copy A's names onto their matches in B, with a preview. Ctrl+click / Shift+click select several rows first.").clicked() {
                acts.push(Action::Diff(DiffAct::BeginPort));
            }
        });
    });
    ui.separator();
    let rh = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
    let n = d.rows.len();
    let mut area = egui::ScrollArea::vertical().id_salt(("diff_rows", &d.a_mod, &d.b_mod)).auto_shrink([false, false]);
    if let Some(i) = d.list_scroll_to.take() { area = area.vertical_scroll_offset((i as f32 * rh - 3.0 * rh).max(0.0)); }
    let mods = ui.ctx().input(|i| i.modifiers);
    area.show_rows(ui, rh, n, |ui, range| {
        for i in range {
            let row = d.rows[i];
            let sel = d.sel == Some(row);
            let multi = d.multi.contains(&row);
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), rh), Sense::click());
            if sel || multi { ui.painter().rect_filled(rect, 2.0, p.sel_bg); } else if resp.hovered() { ui.painter().rect_filled(rect, 2.0, p.hover_bg); }
            let mut x = rect.left() + 4.0;
            let y = rect.center().y;
            let font = egui::TextStyle::Body.resolve(ui.style());
            let small = egui::TextStyle::Small.resolve(ui.style());
            let paint = |x: &mut f32, t: &str, col: Color32, f: &egui::FontId, maxw: f32| {
                let g = ui.painter().layout_no_wrap(t.to_string(), f.clone(), col);
                let w = g.size().x.min(maxw);
                let clip = egui::Rect::from_min_max(egui::pos2(*x, rect.top()), egui::pos2(*x + maxw, rect.bottom()));
                ui.painter().with_clip_rect(clip).galley(egui::pos2(*x, y - g.size().y / 2.0), g, col);
                *x += w + 6.0;
            };
            let w = rect.width();
            match row {
                Row::Pair(pi) => {
                    let pr = &c.pairs[pi as usize];
                    let cf = confidence(c.kind, pr);
                    paint(&mut x, &(pr.tier as char).to_string(), conf_color(p, cf), &small, 12.0);
                    let an = name_in(cx.a, pr.a);
                    let bn = name_in(cx.b, pr.b);
                    let same = an == bn;
                    let nw = (w - 150.0).max(120.0);
                    if same { paint(&mut x, &an, p.text, &font, nw); }
                    else { paint(&mut x, &an, p.text, &font, nw * 0.5); paint(&mut x, "->", p.muted, &small, 12.0); paint(&mut x, &bn, if bn.starts_with("sub_") { p.muted } else { p.typ }, &font, nw * 0.5 - 18.0); }
                    // right side: delta + flags
                    let sa = cx.a.and_then(|m| m.find(pr.a)).map(|f| f.size).unwrap_or(0);
                    let sb = cx.b.and_then(|m| m.find(pr.b)).map(|f| f.size).unwrap_or(0);
                    let delta = if pr.insns_a > 0 || pr.insns_b > 0 { format!("{}->{} ins", pr.insns_a, pr.insns_b) } else if sa == 0 || sb == 0 { format!("score {:.1}", pr.score) } else { format!("{}->{} B", sa, sb) };
                    let mut flags = String::new();
                    if pr.suspect { flags.push_str(" SUSPECT"); } else if pr.changed { flags.push_str(" CHANGED"); }
                    let ev = d.equiv_of(&d.a_mod, pr.a).or_else(|| d.equiv_of(&d.b_mod, pr.b)).map(|(_, e)| eq_kind(&e.cls));
                    let sy = d.symeq.get(&(pr.a, pr.b)).and_then(|s| s.ready()).map(|s| s.verdict);
                    let right = format!("{delta}{flags}");
                    let g = ui.painter().layout_no_wrap(right, small.clone(), if pr.suspect { p.bad } else if pr.changed { p.lib } else { p.muted });
                    let rx = rect.right() - g.size().x - 22.0;
                    ui.painter().rect_filled(egui::Rect::from_min_max(egui::pos2(rx - 4.0, rect.top()), rect.right_bottom()), 0.0, if sel || multi { p.sel_bg } else if resp.hovered() { p.hover_bg } else { ui.visuals().panel_fill });
                    ui.painter().galley(egui::pos2(rx, y - g.size().y / 2.0), g, p.text);
                    let dot = egui::pos2(rect.right() - 10.0, y);
                    if let Some(v) = sy { ui.painter().circle_filled(dot, 4.5, sym_color(p, v)); }
                    else if let Some(k) = ev { ui.painter().circle_filled(dot, 4.5, eq_color(p, k)); }
                }
                Row::OnlyA(r) => {
                    paint(&mut x, "-", p.bad, &font, 12.0);
                    paint(&mut x, &name_in(cx.a, r), p.text, &font, w - 140.0);
                    let s = cx.a.and_then(|m| m.find(r)).map(|f| f.size).unwrap_or(0);
                    paint(&mut x, &format!("only in A, {s} B"), p.muted, &small, 120.0);
                }
                Row::OnlyB(r) => {
                    paint(&mut x, "+", p.good, &font, 12.0);
                    paint(&mut x, &name_in(cx.b, r), p.text, &font, w - 140.0);
                    let s = cx.b.and_then(|m| m.find(r)).map(|f| f.size).unwrap_or(0);
                    paint(&mut x, &format!("only in B, {s} B"), p.muted, &small, 120.0);
                }
            }
            if resp.clicked() {
                if mods.command {
                    if !d.multi.remove(&row) { d.multi.insert(row); }
                    if let Some(s) = d.sel { d.multi.insert(s); }
                    d.anchor = Some(i);
                } else if mods.shift {
                    let a = d.anchor.or_else(|| d.sel.and_then(|s| d.rows.iter().position(|r| *r == s))).unwrap_or(i);
                    d.multi = d.rows[a.min(i)..=a.max(i)].iter().copied().collect();
                } else {
                    d.multi.clear();
                    d.anchor = Some(i);
                }
                acts.push(Action::Diff(DiffAct::Select(row)));
            }
            if resp.double_clicked() {
                match row { Row::Pair(pi) => acts.push(Action::Diff(DiffAct::OpenIn(true, c.pairs[pi as usize].b))), Row::OnlyA(r) => acts.push(Action::Diff(DiffAct::OpenIn(false, r))), Row::OnlyB(r) => acts.push(Action::Diff(DiffAct::OpenIn(true, r))) }
            }
        }
    });
}

// ----------------------------------------------------------------------------------------- detail

fn detail(ui: &mut Ui, d: &mut DiffState, c: &Corr, cx: &Ctx, p: &Pal, acts: &mut Vec<Action>) {
    let Some((pa, pb)) = d.sel_pair() else {
        ui.add_space(20.0);
        ui.label(RichText::new("Pick a function on the left. Up / Down move, Enter opens it in its module, [ and ] step through changes.").color(p.muted));
        return;
    };
    let pair = pa.and_then(|a| c.of_a(a)).filter(|x| Some(x.b) == pb).cloned();
    // header: names, open buttons, badges
    ui.horizontal_wrapped(|ui| {
        if let Some(a) = pa {
            ui.label(RichText::new("A").color(p.muted));
            if ui.link(RichText::new(name_in(cx.a, a)).strong()).on_hover_text(format!("{} +{}  -- open it in {} (switches module)", d.a_mod, crate::util::hex(a), d.a_mod)).clicked() { acts.push(Action::Diff(DiffAct::OpenIn(false, a))); }
            ui.label(RichText::new(crate::util::hex(a)).color(p.addr).monospace());
        } else {
            ui.label(RichText::new("A: no counterpart (added in B or not matched)").color(p.good));
        }
        ui.label(RichText::new("<->").color(p.muted));
        if let Some(b) = pb {
            ui.label(RichText::new("B").color(p.muted));
            if ui.link(RichText::new(name_in(cx.b, b)).strong()).on_hover_text(format!("{} +{}  -- open it in {} (switches module)", d.b_mod, crate::util::hex(b), d.b_mod)).clicked() { acts.push(Action::Diff(DiffAct::OpenIn(true, b))); }
            ui.label(RichText::new(crate::util::hex(b)).color(p.addr).monospace());
        } else {
            ui.label(RichText::new("B: no counterpart (removed in B or not matched)").color(p.bad));
        }
    });
    ui.horizontal_wrapped(|ui| {
        if let Some(pr) = &pair {
            let cf = confidence(c.kind, pr);
            badge(ui, &format!("tier {}", pr.tier as char), p.accent, tier_label(c.kind, pr.tier));
            badge(ui, &format!("{} confidence{}", cf.as_str(), if c.kind != CorrKind::BuildDiff { format!(" (score {:.2})", pr.score) } else { String::new() }), conf_color(p, cf), "How sure the match is (from its tier, score and flags). A ported name is written with this confidence.");
            if pr.suspect { badge(ui, "SUSPECT", p.bad, "Body size differs more than 2x: check the match before trusting it"); }
            else if pr.changed { badge(ui, "CHANGED", p.lib, "The instruction structure differs between the builds"); }
        }
        for (side, m, r) in [(false, &d.a_mod, pa), (true, &d.b_mod, pb)] {
            let Some(r) = r else { continue };
            if let Some((lab, e)) = d.equiv_of(m, r) {
                let k = eq_kind(&e.cls);
                if badge(ui, &format!("{}: {}", if side { "B" } else { "A" }, if e.cls.is_empty() { "eq" } else { &e.cls }), eq_color(p, k), &format!("{lab}: {}\n(click: Evidence)", eq_describe(&e.cls))).interact(Sense::click()).clicked() { d.tab = DetailTab::Evidence; }
            }
        }
        if let (Some(a), Some(b)) = (pa, pb) {
            match d.symeq.get(&(a, b)) {
                Some(Slot::Ready(s)) => { if badge(ui, &format!("symeq {:?}", s.verdict).to_uppercase(), sym_color(p, s.verdict), &s.head).interact(Sense::click()).clicked() { d.tab = DetailTab::Evidence; } }
                Some(Slot::Loading { .. }) => { ui.spinner(); ui.label(RichText::new("symeq...").color(p.muted)); }
                _ => {}
            }
        }
    });
    ui.horizontal(|ui| {
        for (t, label, key) in [(DetailTab::Code, "C code", "1"), (DetailTab::Calls, "Calls", "2"), (DetailTab::Shape, "Shape", "3"), (DetailTab::Evidence, "Evidence", "4")] {
            if ui.selectable_label(d.tab == t, label).on_hover_text(format!("key {key}")).clicked() { d.tab = t; }
        }
    });
    ui.separator();
    match d.tab {
        DetailTab::Code => code(ui, d, pa, pb, p, acts),
        DetailTab::Calls => calls(ui, d, c, cx, pa, pb, p, acts),
        DetailTab::Shape => shape(ui, d, pair.as_ref(), pa, pb, p),
        DetailTab::Evidence => evidence(ui, d, pa, pb, p, acts),
    }
}

fn slot_state<T>(ui: &mut Ui, s: Option<&Slot<T>>, what: &str, p: &Pal) -> bool {
    match s {
        Some(Slot::Ready(_)) => true,
        Some(Slot::Failed(e)) => { ui.colored_label(p.bad, format!("{what}: {}", e.message)); false }
        _ => { ui.horizontal(|ui| { ui.spinner(); ui.label(RichText::new(format!("{what}...")).color(p.muted)); }); false }
    }
}

fn code(ui: &mut Ui, d: &mut DiffState, pa: Option<u64>, pb: Option<u64>, p: &Pal, acts: &mut Vec<Action>) {
    let ta = pa.and_then(|a| d.side.get(&(false, a))).and_then(|s| s.text.ready()).cloned();
    let tb = pb.and_then(|b| d.side.get(&(true, b))).and_then(|s| s.text.ready()).cloned();
    let (Some(a), Some(b)) = (pa, pb) else {
        // one-sided function: its C alone
        let (t, side, r) = if let Some(a) = pa { (ta, false, a) } else { (tb, true, pb.unwrap_or(0)) };
        if !slot_state(ui, d.side.get(&(side, r)).map(|s| &s.text), "Decompiling", p) { return; }
        let t = t.unwrap_or_default();
        let rh = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
        egui::ScrollArea::both().id_salt("diff_one").auto_shrink([false, false]).show_rows(ui, rh, t.len(), |ui, range| {
            for i in range { ui.label(RichText::new(&t[i]).monospace().color(if side { p.good } else { p.bad })); }
        });
        return;
    };
    let ok_a = slot_state(ui, d.side.get(&(false, a)).map(|s| &s.text), "Decompiling A", p);
    let ok_b = slot_state(ui, d.side.get(&(true, b)).map(|s| &s.text), "Decompiling B", p);
    if !(ok_a && ok_b) { return; }
    let (ta, tb) = (ta.unwrap_or_default(), tb.unwrap_or_default());
    if !slot_state(ui, d.tdiff.get(&(a, b)), "Aligning", p) { return; }
    let Some(td) = d.tdiff.get(&(a, b)).and_then(|s| s.ready()).cloned() else { return };
    ui.horizontal(|ui| {
        let s = &td.stats;
        if s.changed + s.added + s.removed == 0 {
            badge(ui, "identical C", p.good, "Every line compares equal (function references compared through the match, addresses masked when that is on)");
        } else {
            badge(ui, &format!("{} changed", s.changed), p.lib, "lines replaced");
            badge(ui, &format!("{} added", s.added), p.good, "lines only in B");
            badge(ui, &format!("{} removed", s.removed), p.bad, "lines only in A");
        }
        ui.label(RichText::new(format!("{} same, {} change blocks", s.same, td.starts.len())).color(p.muted));
        if ui.add_enabled(!td.starts.is_empty(), egui::Button::new("Prev change")).on_hover_text("Previous change ([)").clicked() { acts.push(Action::Diff(DiffAct::NextChange(-1))); }
        if ui.add_enabled(!td.starts.is_empty(), egui::Button::new("Next change")).on_hover_text("Next change (] or F8)").clicked() { acts.push(Action::Diff(DiffAct::NextChange(1))); }
        if !td.starts.is_empty() { ui.label(RichText::new(format!("{}/{}", d.cur_change + 1, td.starts.len())).color(p.muted)); }
        let mut m = d.mask_addrs;
        if ui.checkbox(&mut m, "ignore addresses").on_hover_text("Compare dword_/off_/sub_ addresses and long hex constants as equal (they move between builds). Calls to matched functions always compare by their match.").changed() {
            d.mask_addrs = m;
            d.tdiff.remove(&(a, b));
        }
    });
    let font = mono(ui.ctx());
    let rh = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
    let rows = &td.rows;
    let mut area = egui::ScrollArea::vertical().id_salt(("diff_code", a, b)).auto_shrink([false, false]);
    if let Some(r) = d.code_scroll_to.take() { area = area.vertical_scroll_offset((r as f32 * rh - 4.0 * rh).max(0.0)); }
    let total = ui.available_rect_before_wrap();
    let map_w = 10.0;
    let cw = ((total.width() - map_w - 8.0) / 2.0).max(100.0);
    let digits = format!("{}", ta.len().max(tb.len())).len().max(3);
    let gut = font.size * 0.62 * digits as f32 + 10.0;
    let (bg_del, bg_add, bg_chg) = if p.dark {
        (Color32::from_rgba_unmultiplied(160, 50, 50, 70), Color32::from_rgba_unmultiplied(50, 150, 70, 70), Color32::from_rgba_unmultiplied(190, 140, 40, 55))
    } else {
        (Color32::from_rgba_unmultiplied(235, 120, 120, 70), Color32::from_rgba_unmultiplied(110, 200, 120, 80), Color32::from_rgba_unmultiplied(240, 190, 80, 80))
    };
    let filler = if p.dark { Color32::from_gray(38) } else { Color32::from_gray(232) };
    let cur_block = td.starts.get(d.cur_change).copied();
    let out = area.show_rows(ui, rh, rows.len(), |ui, range| {
        for i in range {
            let r = rows[i];
            let (rect, _) = ui.allocate_exact_size(egui::vec2(cw * 2.0 + 4.0, rh), Sense::hover());
            let left = egui::Rect::from_min_size(rect.min, egui::vec2(cw, rh));
            let right = egui::Rect::from_min_size(egui::pos2(rect.left() + cw + 4.0, rect.top()), egui::vec2(cw, rh));
            let (la, lb) = match r.op { Op::Same => (None, None), Op::Del => (Some(bg_del), None), Op::Add => (None, Some(bg_add)), Op::Change => (Some(bg_chg), Some(bg_chg)) };
            for (half, line, bg, txt, col) in [(left, r.a, la, &ta, p.bad), (right, r.b, lb, &tb, p.good)] {
                match line {
                    None => { ui.painter().rect_filled(half, 0.0, filler); }
                    Some(n) => {
                        if let Some(bg) = bg { ui.painter().rect_filled(half, 0.0, bg); }
                        let pt = ui.painter().with_clip_rect(half);
                        pt.text(egui::pos2(half.left() + gut - 6.0, half.center().y), egui::Align2::RIGHT_CENTER, format!("{}", n + 1), font.clone(), p.muted);
                        let t = txt.get(n as usize).map(|s| s.as_str()).unwrap_or("");
                        let c = if r.op == Op::Same { p.text } else if r.op == Op::Change { p.text } else { col };
                        pt.text(egui::pos2(half.left() + gut, half.center().y), egui::Align2::LEFT_CENTER, t, font.clone(), c);
                    }
                }
            }
            if Some(i) == cur_block { ui.painter().rect_stroke(egui::Rect::from_min_max(rect.min, egui::pos2(rect.left() + 3.0, rect.bottom())), 0.0, egui::Stroke::new(2.0, p.accent), egui::StrokeKind::Inside); }
        }
    });
    // the change map: where in the function the differences are; click to jump
    let view = out.inner_rect;
    let strip = egui::Rect::from_min_max(egui::pos2(view.right() - map_w, view.top()), view.right_bottom());
    let resp = ui.interact(strip, ui.id().with("diffmap"), Sense::click_and_drag());
    let pt = ui.painter();
    pt.rect_filled(strip, 2.0, filler);
    let n = rows.len().max(1) as f32;
    for (i, r) in rows.iter().enumerate() {
        if r.op == Op::Same { continue; }
        let y = strip.top() + strip.height() * i as f32 / n;
        let col = match r.op { Op::Del => p.bad, Op::Add => p.good, _ => p.lib };
        pt.rect_filled(egui::Rect::from_min_size(egui::pos2(strip.left() + 1.0, y), egui::vec2(map_w - 2.0, (strip.height() / n).max(2.0))), 0.0, col);
    }
    let vis_top = out.state.offset.y / rh;
    let vis_n = view.height() / rh;
    pt.rect_stroke(egui::Rect::from_min_size(egui::pos2(strip.left(), strip.top() + strip.height() * vis_top / n), egui::vec2(map_w, (strip.height() * vis_n / n).max(4.0))), 1.0, egui::Stroke::new(1.0, p.accent), egui::StrokeKind::Inside);
    if resp.clicked() || resp.dragged() {
        if let Some(pos) = resp.interact_pointer_pos() {
            let at = (((pos.y - strip.top()) / strip.height()) * n) as usize;
            d.code_scroll_to = Some(at.min(rows.len().saturating_sub(1)) + 4);
        }
    }
}

fn call_list(ui: &mut Ui, title: &str, list: &[Related], marks: &[CallMark], b_side: bool, other: Option<&ModuleData>, p: &Pal, acts: &mut Vec<Action>) {
    ui.label(RichText::new(title).strong());
    let (mut m, mut x, mut u) = (0, 0, 0);
    for k in marks { match k { CallMark::Matched(_) => m += 1, CallMark::Moved(_) => x += 1, CallMark::Unmatched => u += 1 } }
    ui.horizontal_wrapped(|ui| {
        badge(ui, &format!("{m} on both"), p.muted, "the counterpart is in the other build's list too");
        if b_side { badge(ui, &format!("{x} added in B"), p.good, "B has this edge; A's counterpart does not"); }
        else { badge(ui, &format!("{x} removed in B"), p.bad, "A has this edge; B's counterpart does not"); }
        badge(ui, &format!("{u} unmatched"), p.lib, "no counterpart known for this function");
    });
    // the differences first, then the rest
    let mut idx: Vec<usize> = (0..list.len()).collect();
    idx.sort_by_key(|&i| match marks.get(i) { Some(CallMark::Moved(_)) => 0, Some(CallMark::Unmatched) => 1, _ => 2 });
    for i in idx {
        let r = &list[i];
        let mk = marks.get(i).copied().unwrap_or(CallMark::Unmatched);
        ui.horizontal(|ui| {
            let (sym, col, tip) = match mk {
                CallMark::Matched(o) => ("=", p.muted, format!("also on the other side: {}", name_in(other, o))),
                CallMark::Moved(o) => if b_side { ("+", p.good, format!("added in B (A's counterpart {} has no such edge)", name_in(other, o))) } else { ("-", p.bad, format!("removed in B (counterpart {} has no such edge)", name_in(other, o))) },
                CallMark::Unmatched => ("?", p.lib, "no counterpart known".to_string()),
            };
            ui.label(RichText::new(sym).monospace().color(col).strong()).on_hover_text(&tip);
            let nm = if r.name.is_empty() { crate::util::hex(r.rva) } else { r.name.clone() };
            if ui.link(RichText::new(nm).color(if matches!(mk, CallMark::Matched(_)) { p.text } else { col })).on_hover_text(format!("{}  {}\n{}", crate::util::hex(r.rva), r.kind, tip)).clicked() {
                acts.push(Action::Diff(DiffAct::OpenIn(b_side, r.rva)));
            }
            if r.kind == "indirect" { ui.label(RichText::new("indirect").small().color(p.muted)); }
            if r.kind == "inlined" { ui.label(RichText::new("inlined").small().color(p.muted)).on_hover_text("No call here: the body was probably pasted in by the compiler or the linker"); }
        });
    }
}

fn calls(ui: &mut Ui, d: &mut DiffState, c: &Corr, cx: &Ctx, pa: Option<u64>, pb: Option<u64>, p: &Pal, acts: &mut Vec<Action>) {
    let get = |b: bool, r: Option<u64>, callers: bool| -> Option<&Slot<Vec<Related>>> { r.and_then(|r| d.side.get(&(b, r))).map(|s| if callers { &s.callers } else { &s.callees }) };
    egui::ScrollArea::vertical().id_salt("diff_calls").auto_shrink([false, false]).show(ui, |ui| {
        for callers in [false, true] {
            let what = if callers { "Callers" } else { "Callees" };
            let la = get(false, pa, callers).and_then(|s| s.ready()).cloned().unwrap_or_default();
            let lb = get(true, pb, callers).and_then(|s| s.ready()).cloned().unwrap_or_default();
            let ra: Vec<u64> = la.iter().map(|r| r.rva).collect();
            let rb: Vec<u64> = lb.iter().map(|r| r.rva).collect();
            let (ma, mb) = mark_calls(&ra, &rb, c);
            ui.columns(2, |cols| {
                if pa.is_some() {
                    if slot_state(&mut cols[0], get(false, pa, callers), &format!("{what} in A"), p) {
                        call_list(&mut cols[0], &format!("{what} in A ({})", la.len()), &la, &ma, false, cx.b, p, acts);
                    }
                }
                if pb.is_some() {
                    if slot_state(&mut cols[1], get(true, pb, callers), &format!("{what} in B"), p) {
                        call_list(&mut cols[1], &format!("{what} in B ({})", lb.len()), &lb, &mb, true, cx.a, p, acts);
                    }
                }
            });
            ui.separator();
        }
    });
}

fn shape(ui: &mut Ui, d: &DiffState, pair: Option<&Pair>, pa: Option<u64>, pb: Option<u64>, p: &Pal) {
    let sa = pa.and_then(|a| d.side.get(&(false, a))).and_then(|s| s.shape.ready()).cloned();
    let sb = pb.and_then(|b| d.side.get(&(true, b))).and_then(|s| s.shape.ready()).cloned();
    if pa.is_some() && sa.is_none() { slot_state(ui, pa.and_then(|a| d.side.get(&(false, a))).map(|s| &s.shape), "Reading A's shape", p); }
    if pb.is_some() && sb.is_none() { slot_state(ui, pb.and_then(|b| d.side.get(&(true, b))).map(|s| &s.shape), "Reading B's shape", p); }
    let td = match (pa, pb) { (Some(a), Some(b)) => d.tdiff.get(&(a, b)).and_then(|s| s.ready()).cloned(), _ => None };
    let lines_a = pa.and_then(|a| d.side.get(&(false, a))).and_then(|s| s.text.ready()).map(|t| t.len() as u64);
    let lines_b = pb.and_then(|b| d.side.get(&(true, b))).and_then(|s| s.text.ready()).map(|t| t.len() as u64);
    let get = |s: &Option<Shape>, f: &dyn Fn(&Shape) -> Option<u64>| s.as_ref().and_then(f);
    let rows: Vec<(&str, Option<u64>, Option<u64>, &str)> = vec![
        ("bytes", get(&sa, &|s| Some(s.size)), get(&sb, &|s| Some(s.size)), "function size in the image"),
        ("instructions", get(&sa, &|s| Some(s.insns)), get(&sb, &|s| Some(s.insns)), "instruction count from the analysis"),
        ("basic blocks", get(&sa, &|s| Some(s.blocks)), get(&sb, &|s| Some(s.blocks)), "control-flow blocks"),
        ("calls made", get(&sa, &|s| Some(s.calls)), get(&sb, &|s| Some(s.calls)), "direct call / tail-call sites"),
        ("strings used", get(&sa, &|s| Some(s.strings)), get(&sb, &|s| Some(s.strings)), "distinct string literals referenced"),
        ("constants", get(&sa, &|s| s.consts), get(&sb, &|s| s.consts), "distinct large immediates"),
        ("lines of C", lines_a, lines_b, "decompiled lines"),
    ];
    egui::Grid::new("diff_shape").striped(true).num_columns(5).spacing([24.0, 6.0]).show(ui, |ui| {
        ui.label(RichText::new("").strong());
        ui.label(RichText::new("A").strong());
        ui.label(RichText::new("B").strong());
        ui.label(RichText::new("change").strong());
        ui.label("");
        ui.end_row();
        for (what, a, b, tip) in rows {
            ui.label(what).on_hover_text(tip);
            let s = |v: Option<u64>| v.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
            ui.label(RichText::new(s(a)).monospace());
            ui.label(RichText::new(s(b)).monospace());
            match (a, b) {
                (Some(x), Some(y)) if x != y => {
                    let dlt = y as i64 - x as i64;
                    let pct = if x > 0 { format!(" ({:+.0}%)", dlt as f64 * 100.0 / x as f64) } else { String::new() };
                    ui.label(RichText::new(format!("{:+}{}", dlt, pct)).monospace().color(if dlt > 0 { p.good } else { p.bad }));
                }
                (Some(_), Some(_)) => { ui.label(RichText::new("same").color(p.muted)); }
                _ => { ui.label(""); }
            }
            ui.label("");
            ui.end_row();
        }
        if let Some(pr) = pair {
            if pr.insns_a > 0 || pr.insns_b > 0 {
                ui.label("builddiff instructions").on_hover_text("as builddiff counted them");
                ui.label(RichText::new(pr.insns_a.to_string()).monospace());
                ui.label(RichText::new(pr.insns_b.to_string()).monospace());
                ui.label(RichText::new(format!("{:+}", pr.insns_b as i64 - pr.insns_a as i64)).monospace());
                ui.label("");
                ui.end_row();
            }
        }
        if let Some(td) = td {
            ui.label("C lines changed").on_hover_text("from the aligned line diff");
            ui.label(RichText::new(format!("{} removed", td.stats.removed)).monospace());
            ui.label(RichText::new(format!("{} added", td.stats.added)).monospace());
            ui.label(RichText::new(format!("{} replaced", td.stats.changed)).monospace());
            ui.label("");
            ui.end_row();
        }
    });
}

fn eq_panel(ui: &mut Ui, side: &str, m: &str, r: u64, label: &str, e: &EqRow, p: &Pal) {
    let k = eq_kind(&e.cls);
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            badge(ui, if e.cls.is_empty() { "eq" } else { &e.cls }, eq_color(p, k), "");
            ui.label(RichText::new(eq_describe(&e.cls)).strong());
        });
        ui.label(RichText::new(format!("{side}: {m} +{} -- {label}, {} random inputs", crate::util::hex(r), e.seeds)).color(p.muted).small());
        if !e.classes.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("per input:").color(p.muted));
                for (c, n) in &e.classes {
                    let cls = if c.is_empty() { "eq" } else { c };
                    badge(ui, &format!("{cls} x{n}"), eq_color(p, eq_kind(c)), &eq_describe(c));
                }
                for (c, n) in &e.skips { badge(ui, &format!("skip {c} x{n}"), p.muted, "inputs not compared"); }
            });
        }
        if !e.detail.is_empty() { ui.label(RichText::new(&*e.detail).monospace()); }
        if let Some(ex) = &e.example {
            let lines = example_lines(ex);
            if !lines.is_empty() {
                ui.label(RichText::new("Example input where they differ:").strong());
                egui::Grid::new(("eqex", side, r)).striped(true).num_columns(3).spacing([14.0, 3.0]).show(ui, |ui| {
                    ui.label(RichText::new("").small());
                    ui.label(RichText::new("original").strong());
                    ui.label(RichText::new("rebuilt").strong());
                    ui.end_row();
                    for l in lines {
                        ui.label(RichText::new(&l.what).color(p.muted));
                        let col = if l.differs { p.bad } else { p.text };
                        ui.label(RichText::new(&l.a).monospace().color(col));
                        ui.label(RichText::new(&l.b).monospace().color(col));
                        ui.end_row();
                    }
                });
            }
        }
    });
}

fn evidence(ui: &mut Ui, d: &mut DiffState, pa: Option<u64>, pb: Option<u64>, p: &Pal, acts: &mut Vec<Action>) {
    egui::ScrollArea::vertical().id_salt("diff_ev").auto_shrink([false, false]).show(ui, |ui| {
        ui.label(RichText::new("Rebuild equivalence test").heading());
        let mut any = false;
        for (side, m, r) in [("A", d.a_mod.clone(), pa), ("B", d.b_mod.clone(), pb)] {
            let Some(r) = r else { continue };
            if let Some((lab, e)) = d.equiv_of(&m, r) {
                let (lab, e) = (lab.to_string(), e.clone());
                eq_panel(ui, side, &m, r, &lab, &e, p);
                any = true;
            }
        }
        if !any {
            ui.label(RichText::new(if d.equiv.is_empty() { "No equivalence results loaded. Load the JSONL that tools/emit/equiv.py writes (original vs rebuilt DLL) with the button above." } else { "No equivalence row for either function of this pair." }).color(p.muted));
        }
        ui.add_space(10.0);
        ui.label(RichText::new("Symbolic equivalence (symeq)").heading());
        ui.label(RichText::new("Summarises both functions' paths as formulas over their inputs and proves them equal, or shows the first path where they differ. Cross-module: the two rvas are compared as given; for a recompiled DLL give the rebuild as B's file and its link map.").color(p.muted).small());
        let (Some(a), Some(b)) = (pa, pb) else { ui.label("Needs a matched pair."); return; };
        egui::Grid::new("symeq_opts").num_columns(2).show(ui, |ui| {
            ui.label("A file (--dllA)").on_hover_text("Optional: point A at a specific file");
            ui.add(egui::TextEdit::singleline(&mut d.symeq_dll_a).hint_text("(the module's own file)").desired_width(380.0));
            ui.end_row();
            ui.label("B file (--dllB)").on_hover_text("Optional: point B at a specific file, e.g. a rebuilt DLL");
            ui.add(egui::TextEdit::singleline(&mut d.symeq_dll_b).hint_text("(the module's own file)").desired_width(380.0));
            ui.end_row();
            ui.label("B link map (--map)").on_hover_text("Linker map of the B build: maps its moved globals / call targets back to A's addresses");
            ui.add(egui::TextEdit::singleline(&mut d.symeq_map).hint_text("(none)").desired_width(380.0));
            ui.end_row();
            ui.label("");
            ui.checkbox(&mut d.symeq_effects, "loop-robust (--effects)").on_hover_text("Compare the set of effect shapes instead of matching per path: tolerates loops the two builds unroll differently");
            ui.end_row();
        });
        let running = d.symeq.get(&(a, b)).is_some_and(|s| s.is_loading());
        if ui.add_enabled(!running, egui::Button::new(RichText::new("Prove equivalence (symeq)").strong())).clicked() { acts.push(Action::Diff(DiffAct::RunSymEq)); }
        match d.symeq.get(&(a, b)) {
            Some(Slot::Ready(s)) => {
                ui.horizontal(|ui| { badge(ui, &format!("{:?}", s.verdict).to_uppercase(), sym_color(p, s.verdict), ""); ui.label(RichText::new(&s.head).monospace()); });
                if !s.body.is_empty() {
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        for l in s.body.lines().take(400) {
                            let t = l.trim_start();
                            let col = if t.starts_with("A ") || t.starts_with("A:") { p.bad } else if t.starts_with("B ") || t.starts_with("B:") { p.good } else if t.ends_with(':') { p.accent } else { p.text };
                            ui.label(RichText::new(l).monospace().color(col));
                        }
                    });
                }
            }
            Some(Slot::Loading { .. }) => { ui.horizontal(|ui| { ui.spinner(); ui.label("summarising both functions..."); }); }
            Some(Slot::Failed(e)) => { ui.colored_label(p.bad, &e.message); }
            _ => {}
        }
    });
}

// ------------------------------------------------------------------------------------------- port

fn port_window(ctx: &egui::Context, d: &mut DiffState, c: &Corr, cx: &Ctx, p: &Pal, acts: &mut Vec<Action>) {
    if d.port.is_none() { return; }
    let mut open = true;
    let (am, bm) = (d.a_mod.clone(), d.b_mod.clone());
    let nsel = d.multi.len().max(d.sel.map_or(0, |_| 1));
    egui::Window::new(format!("Port names {am} -> {bm}")).id(egui::Id::new("port_win")).open(&mut open).default_size([760.0, 520.0]).collapsible(false).show(ctx, |ui| {
        let Some(ps) = d.port.as_mut() else { return };
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            changed |= ui.radio_value(&mut ps.selected_only, true, format!("selected rows ({nsel})")).changed();
            changed |= ui.radio_value(&mut ps.selected_only, false, format!("every matched row the list shows ({})", d.rows.iter().filter(|r| matches!(r, Row::Pair(_))).count())).changed();
        });
        ui.horizontal_wrapped(|ui| {
            changed |= ui.checkbox(&mut ps.with_suspect, "include SUSPECT matches").on_hover_text("Off: a match whose size differs >2x is skipped").changed();
            let force_col = if ps.force { p.bad } else { p.text };
            changed |= ui.checkbox(&mut ps.force, RichText::new("overwrite names B already has").color(force_col)).on_hover_text("Off (default): a real name in B is never replaced. On: runs names import --force.").changed();
            ui.label("confidence:");
            let txt = ps.fixed_conf.map(|c| c.as_str()).unwrap_or("per match");
            egui::ComboBox::from_id_salt("port_conf").selected_text(txt).show_ui(ui, |ui| {
                changed |= ui.selectable_value(&mut ps.fixed_conf, None, "per match (tier / score / flags)").changed();
                for cf in [Conf::High, Conf::Med, Conf::Low] { changed |= ui.selectable_value(&mut ps.fixed_conf, Some(cf), cf.as_str()).changed(); }
            });
        });
        if changed { acts.push(Action::Diff(DiffAct::RefreshPort)); }
        let mut counts: std::collections::BTreeMap<&str, usize> = Default::default();
        for r in &ps.rows { *counts.entry(r.status.label()).or_default() += 1; }
        let writes = ps.rows.iter().filter(|r| r.status.writes()).count();
        ui.horizontal_wrapped(|ui| {
            for (k, n) in &counts {
                let col = match *k { "new" => p.good, "overwrite" => p.bad, "same" | "A unnamed" => p.muted, _ => p.lib };
                badge(ui, &format!("{n} {k}"), col, "");
            }
            for cf in [Conf::High, Conf::Med, Conf::Low] {
                let n = ps.rows.iter().filter(|r| r.status.writes() && r.conf == cf).count();
                if n > 0 { badge(ui, &format!("{n} at {}", cf.as_str()), conf_color(p, cf), "the confidence these names are written with; low shows as a guess (name?) everywhere"); }
            }
        });
        ui.horizontal(|ui| {
            ui.radio_value(&mut ps.show, PortShow::Writes, "show what is written");
            ui.radio_value(&mut ps.show, PortShow::All, "show every row");
        });
        let shown: Vec<&PortRow> = ps.rows.iter().filter(|r| ps.show == PortShow::All || r.status.writes()).collect();
        let rh = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
        egui::ScrollArea::vertical().id_salt("port_rows").max_height(260.0).auto_shrink([false, true]).show_rows(ui, rh, shown.len(), |ui, range| {
            egui::Grid::new("port_grid").num_columns(5).spacing([12.0, 2.0]).min_row_height(rh - 4.0).show(ui, |ui| {
                for r in &shown[range] {
                    ui.label(RichText::new(crate::util::hex(r.b)).monospace().color(p.addr));
                    ui.label(RichText::new(if r.b_name.is_empty() { "-" } else { &r.b_name }).color(p.muted));
                    ui.label(RichText::new(format!("-> {}", if r.name.is_empty() { "(none)" } else { &r.name })).strong());
                    badge(ui, r.conf.as_str(), conf_color(p, r.conf), &format!("tier {}", r.tier as char));
                    let col = match r.status { PortStatus::New => p.good, PortStatus::Overwrite => p.bad, PortStatus::Kept | PortStatus::Suspect => p.lib, _ => p.muted };
                    ui.label(RichText::new(r.status.label()).color(col));
                    ui.end_row();
                }
            });
        });
        ui.separator();
        ui.label(RichText::new(format!("Writes through: reverseme names {bm} import --from file <preview> --by diff:{am} --confidence <c>{}  (one run per confidence; the warm backend is refreshed after)", if ps.force { " --force" } else { "" })).color(p.muted).small());
        ui.horizontal(|ui| {
            let busy = ps.dry.is_loading() || ps.applied.is_loading();
            if ui.add_enabled(writes > 0 && !busy, egui::Button::new("Check with the CLI (dry run)")).on_hover_text("names import --dry-run: the store's own count of what would be written and kept").clicked() { acts.push(Action::Diff(DiffAct::PortDryRun)); }
            if ui.add_enabled(writes > 0 && !busy, egui::Button::new(RichText::new(format!("Port {writes} name(s)")).strong())).clicked() { acts.push(Action::Diff(DiffAct::PortApply)); }
            if busy { ui.spinner(); }
        });
        for (what, s) in [("Dry run", &ps.dry), ("Written", &ps.applied)] {
            match s {
                Slot::Ready(t) => { ui.label(RichText::new(what).strong()); egui::ScrollArea::vertical().id_salt(what).max_height(110.0).show(ui, |ui| ui.label(RichText::new(t).monospace().small())); }
                Slot::Failed(e) => { ui.colored_label(p.bad, format!("{what}: {}", e.message)); }
                _ => {}
            }
        }
        if c.kind == CorrKind::BuildDiff {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Or port every annotation record (names, tags, notes) by builddiff's own rules:").color(p.muted));
                if !d.port_all_confirm {
                    if ui.button("builddiff --port...").on_hover_text("Never overwrites a name B has (except earlier builddiff / sig names), skips SUSPECT matches, lowers a high record on a CHANGED function to med").clicked() { d.port_all_confirm = true; }
                } else {
                    ui.colored_label(p.lib, format!("Copy all of {am}'s records onto {bm}?"));
                    if ui.button("Yes, port everything").clicked() { acts.push(Action::Diff(DiffAct::PortAll)); }
                    if ui.button("No").clicked() { d.port_all_confirm = false; }
                }
                if d.port_all.is_loading() { ui.spinner(); }
                if let Slot::Ready(t) = &d.port_all { ui.label(RichText::new(t.lines().rev().find(|l| l.contains("ported")).unwrap_or("done")).monospace().small()); }
            });
        }
        let _ = cx;
    });
    if !open { acts.push(Action::Diff(DiffAct::ClosePort)); }
}
