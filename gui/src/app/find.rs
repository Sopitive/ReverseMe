//! Ctrl+F in a function: what is looked for, the hits in its C and its instructions, and going from one to the next.
//! A hit becomes the selection, so the other view follows it as it follows a click (app/link.rs).
use super::core::{FnMode, FnState, Pane};
use super::seldocs::{AsmSel, CodeSel};
use crate::model::findtext::{self as ft, Hit, Query};
use crate::model::textsel::{Pos, SelDoc, Selection};
use crate::model::ModuleData;
use std::rc::Rc;

#[derive(Default)]
pub struct FindBar {
    pub open: bool,
    /// Put the keyboard into the text box.
    pub focus: bool,
    pub q: Query,
}

/// The hits of one function; kept until the text or the question changes.
#[derive(Default)]
pub struct Hits { key: (Query, usize, usize, usize, bool, bool), pub code: Vec<Hit>, pub asm: Vec<Hit> }

impl Hits { pub fn of(&self, p: Pane) -> &[Hit] { if p == Pane::Code { &self.code } else { &self.asm } } }

/// Open the bar with what is selected (one line of it), or keep what was looked for.
pub fn open(bar: &mut FindBar, st: &mut FnState, md: &ModuleData) {
    if st.mode == FnMode::Graph { st.mode = FnMode::Code; }
    bar.open = true; bar.focus = true;
    let picked = |s: &Selection, d: &dyn SelDoc| s.range().filter(|(a, b)| a.line == b.line).map(|(a, b)| d.line(a.line).chars().skip(a.col).take(b.col - a.col).collect::<String>());
    let t = match st.focus {
        Pane::Code => st.decomp.ready().and_then(|d| picked(&st.code_sel, &CodeSel::new(d, st.show_hints, &st.collapsed))),
        Pane::Asm => st.disasm.ready().and_then(|d| picked(&st.asm_sel, &AsmSel::new(d, md, st.bytes_on))),
    };
    if let Some(t) = t.filter(|t| !t.trim().is_empty()) { bar.q.text = t; }
}

/// Bring `st.hits` in step with the bar.
pub fn refresh(bar: &FindBar, st: &mut FnState, md: &ModuleData) {
    if !bar.open || bar.q.text.is_empty() { st.hits = None; return; }
    let ptr = |p: Option<*const u8>| p.map_or(0, |p| p as usize);
    let key = (bar.q.clone(), md as *const ModuleData as usize, ptr(st.decomp.ready().map(|d| std::sync::Arc::as_ptr(d) as *const u8)), ptr(st.disasm.ready().map(|d| std::sync::Arc::as_ptr(d) as *const u8)), st.bytes_on, st.show_hints);
    if st.hits.as_ref().is_some_and(|h| h.key == key) { return; }
    let (mut code, mut asm) = (vec![], vec![]);
    if let Some(d) = st.decomp.ready() {
        let none = Default::default();
        let sd = CodeSel::new(d, st.show_hints, &none);   // folded lines are searched too
        for i in 0..sd.line_count() { if !sd.hidden(i) { ft::in_line(&bar.q, i, &sd.line(i), &mut code); } }
    }
    if let Some(d) = st.disasm.ready() {
        let sd = AsmSel::new(d, md, st.bytes_on);
        for i in 0..sd.line_count() { ft::in_line(&bar.q, i, &sd.line(i), &mut asm); }
    }
    st.hits = Some(Rc::new(Hits { key, code, asm }));
}

/// Go to the next / previous hit in the view that has the keyboard. `typing`: stay on the one at the caret when it still fits.
pub fn step(st: &mut FnState, md: &ModuleData, back: bool, typing: bool) {
    let Some(h) = st.hits.clone() else { return };
    let (sel, view) = if st.focus == Pane::Code { (&st.code_sel, &st.code_view) } else { (&st.asm_sel, &st.asm_view) };
    // from the selection; without one, from the top of what is on screen
    let at = sel.range().map(|r| r.0).or(sel.active.then_some(sel.head)).unwrap_or_else(|| Pos::new(view.row as usize, 0));
    let Some(hit) = ft::next(h.of(st.focus), at, back, typing || sel.is_empty()) else { return };
    go(st, md, st.focus, hit);
}

fn go(st: &mut FnState, md: &ModuleData, pane: Pane, hit: Hit) {
    let set = |s: &mut Selection, d: &dyn SelDoc| { s.press(d, hit.start(), 1, false); s.drag(d, hit.end()); };
    match pane {
        Pane::Code => {
            let Some(d) = st.decomp.ready().cloned() else { return };
            st.collapsed.retain(|&f| !(f < hit.line && d.folds.get(f).copied().flatten().is_some_and(|e| hit.line < e)));   // open what hides it
            set(&mut st.code_sel, &CodeSel::new(&d, st.show_hints, &st.collapsed));
            st.link.scroll_code = Some(hit.line);
            st.code_view.want_col = Some((hit.from, hit.to));
        }
        Pane::Asm => {
            let Some(d) = st.disasm.ready().cloned() else { return };
            set(&mut st.asm_sel, &AsmSel::new(&d, md, st.bytes_on));
            st.link.scroll_asm = Some(hit.line);
            st.asm_view.want_col = Some((hit.from, hit.to));
        }
    }
}
