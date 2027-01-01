//! Scrolling on from a function into the ones around it, in the disassembly.
use super::core::*;
use super::slot::Slot;
use super::tabs::TabKind;
use crate::model::textsel::{Pos, Selection};
use crate::model::{graph, listing, loaders, nearby, ModuleData};
use std::sync::Arc;

/// Rows left before an end of the list when more is asked for.
const AHEAD: f32 = 300.0;

/// Which way the list has to grow for what is on screen (true: up).
pub fn wanted(st: &FnState, d: &DisasmDoc) -> Option<bool> {
    let v = &st.asm_view;
    if !st.grown.is_empty() { return None; }
    if !d.d.at_end && v.row + v.page + AHEAD > d.d.items.len() as f32 { return Some(false); }
    (!d.d.at_start && v.row < AHEAD).then_some(true)
}

fn moved(s: &Selection, f: &dyn Fn(usize) -> usize) -> Selection {
    let m = |p: Pos| Pos { line: f(p.line), ..p };
    Selection { anchor: m(s.anchor), head: m(s.head), base: (m(s.base.0), m(s.base.1)), ..s.clone() }
}

/// Take a grown list over. Only while no button is held: a drag counts in rows.
pub fn take(st: &mut FnState) {
    if !matches!(&st.grown, Slot::Ready(_)) { return; }
    let Slot::Ready(g) = std::mem::take(&mut st.grown) else { return };
    if !st.disasm.ready().is_some_and(|d| Arc::ptr_eq(d, &g.from)) { return; }   // another list by now
    st.disasm = Slot::Ready(g.to);
    let k = g.shift;
    if k == 0 { return; }
    let up = |i: usize| i + k;
    st.asm_sel = moved(&st.asm_sel, &up);
    st.link.last_asm.0.line += k;
    st.link.last_asm.1.line += k;
    st.sel_item = st.sel_item.map(up);
    st.link.scroll_asm = st.link.scroll_asm.map(up);
    st.link.asm_items = std::mem::take(&mut st.link.asm_items).into_iter().map(|(i, e)| (i + k, e)).collect();
    st.link.preview_asm.clear();
    st.link.hover_asm_item = None;
    st.hits = None;
    st.asm_view.put(st.asm_view.row + k as f32);
}

/// The function whose row has the caret, when it is not the one the view is for.
pub fn entered(st: &FnState, d: &DisasmDoc, md: &ModuleData, fn_rva: u64) -> Option<u64> {
    if st.focus != Pane::Asm || !st.asm_sel.active || !st.asm_sel.is_empty() { return None; }
    let i = st.asm_sel.caret_line()?;
    if d.d.own.contains(&i) { return None; }
    let f = md.containing(d.d.rva_at(i)?)?.rva;
    (f != fn_rva).then_some(f)
}

impl Core {
    pub fn grow_asm(&mut self, rva: u64, up: bool) {
        let Screen::Main(l) = &mut self.screen else { return };
        let (md, module) = (l.md.clone(), l.md.name.clone());
        let Some(st) = l.fns.get_mut(&rva) else { return };
        let Some(from) = st.disasm.ready().cloned().filter(|_| st.grown.is_empty()) else { return };
        let m = module.clone();
        let c = self.jobs.spawn(format!("Reading the functions {} {}", if up { "before" } else { "after" }, md.name_of(rva)), move |be, c| {
            let src = nearby::Source { raw: &|r| loaders::disassemble(be, &m, r, c), bytes: &|lo, n| listing::read_bytes(be, &md, lo, n, c).ok() };
            let (d, shift) = nearby::grow(&from.d, &md, up, &src)?;
            let cfg = graph::build_cfg(&d);
            Ok(Grown { from: from.clone(), to: Arc::new(DisasmDoc { d, cfg }), shift })
        }, move |core, r| {
            if let Some(st) = core.module(&module).and_then(|l| l.fns.get_mut(&rva)) { st.grown.set(r); }
        });
        if let Some(st) = self.loaded().and_then(|l| l.fns.get_mut(&rva)) { st.grown.start(c); }
    }

    /// Go to the function the caret is in now. The disassembly stays where it is on screen; the rest follows.
    pub fn enter_fn(&mut self, from: u64, to: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        let md = l.md.clone();
        let Some(old) = l.fns.get_mut(&from) else { return };
        let Some((d, cut)) = old.disasm.ready().and_then(|d| nearby::enter(&d.d, &md, to)) else { self.goto(to); return };
        let (sel, view, scroll) = (moved(&old.asm_sel, &|i| i.saturating_sub(cut)), old.asm_view, old.link.scroll_asm.take());
        let (mode, pref) = (old.mode, old.bytes_pref);
        // going back shows the function that was left, not where its neighbour was clicked
        old.asm_sel.clear();
        old.sel_item = None;
        old.link.code_lines.clear();
        let own = old.disasm.ready().map(|d| d.d.own.clone()).unwrap_or_default();
        let on_screen = |r: f32| r + view.page > own.start as f32 && r < own.end as f32;
        if !on_screen(view.row) { old.asm_view.put(own.start as f32); }
        if let Some(i) = l.tabs.iter().position(|t| *t == TabKind::Function(from)) { l.active = i; }
        self.goto(to);
        let Some(st) = self.loaded().and_then(|l| l.fns.get_mut(&to)) else { return };
        let cfg = graph::build_cfg(&d);
        st.disasm.cancel();
        st.grown.cancel();
        st.grown = Slot::Empty;
        st.disasm = Slot::Ready(Arc::new(DisasmDoc { d, cfg }));
        st.sel_item = sel.caret_line();
        st.asm_sel = sel;
        st.asm_view = view;
        st.asm_view.put(view.row - cut as f32);
        st.link = LinkState { scroll_asm: scroll.map(|i| i.saturating_sub(cut)), ..Default::default() };
        (st.mode, st.drawn, st.align, st.hits) = (mode, Some(mode), None, None);
        (st.bytes_pref, st.focus) = (pref, Pane::Asm);
    }
}
