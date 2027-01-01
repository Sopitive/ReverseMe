//! The linked selection between the decompiled C and the disassembly, driven by the line map.
//! A selection in one view highlights what it maps to in the other (and asks to scroll there); nothing here pushes
//! history entries - only changing function does.
use super::core::{DecompDoc, DisasmDoc, FnMode, FnState, Pane};
use super::seldocs::{AsmSel, CodeSel};
use crate::model::linemap::Emph;
use crate::model::textsel::{Selection, SelDoc};
use crate::model::ModuleData;
use std::collections::HashMap;

fn key(s: &Selection) -> (crate::model::textsel::Pos, crate::model::textsel::Pos, bool) {
    (s.anchor, s.head, s.active)
}

fn emph(prim: bool) -> Emph {
    if prim { Emph::Primary } else { Emph::Secondary }
}

/// Items of the disassembly for instruction RVAs, with emphasis.
fn items_for(da: &DisasmDoc, v: &[(u64, bool)]) -> HashMap<usize, Emph> {
    let mut m: HashMap<usize, Emph> = HashMap::new();
    for &(rva, prim) in v {
        if let Some(i) = da.d.item_covering(rva) {
            let e = m.entry(i).or_insert(emph(prim));
            if prim {
                *e = Emph::Primary;
            }
        }
    }
    m
}

fn hex(v: u64) -> String {
    format!("0x{:X}", v)
}

/// Selected C lines -> instructions. Returns the status text.
fn code_to_asm(st: &mut FnState, dc: &DecompDoc, da: &DisasmDoc, md: &ModuleData) {
    let Some(lm) = &dc.linemap else { return };
    let sd = CodeSel::new(dc, st.show_hints, &st.collapsed);
    let lines = st.code_sel.visible_lines(&sd);
    let v = lm.insns_of_lines(&lines);
    st.link.asm_items = items_for(da, &v);
    st.link.code_lines.clear();
    st.link.scroll_asm = v.iter().find(|x| x.1).or(v.first()).and_then(|x| da.d.item_covering(x.0));
    let approx = lines.iter().any(|&l| lm.approximate(lm.nearest_mapped_line(l).unwrap_or(l)));
    st.link.status = match (v.first(), v.last()) {
        (Some(a), Some(b)) => format!(
            "C line{} {} -> {}{} ({} instruction{}{})",
            if lines.len() == 1 { "" } else { "s" },
            if lines.len() == 1 { (lines[0] + 1).to_string() } else { format!("{}-{}", lines[0] + 1, lines[lines.len() - 1] + 1) },
            hex(md.image_base + a.0),
            if a.0 == b.0 { String::new() } else { format!("..{}", hex(md.image_base + b.0)) },
            v.len(),
            if v.len() == 1 { "" } else { "s" },
            if approx { ", approximate" } else { "" }
        ),
        _ => "This C line maps to no instruction".into(),
    };
}

/// Selected instructions -> C lines.
fn asm_to_code(st: &mut FnState, dc: &DecompDoc, da: &DisasmDoc, md: &ModuleData) {
    let Some(lm) = &dc.linemap else { return };
    let sd = AsmSel::new(da, md, false);
    let rvas = sd.insn_rvas(st.asm_sel.lines());
    let v = lm.lines_of_insns(&rvas);
    st.link.code_lines = v.iter().cloned().collect();
    st.link.asm_items.clear();
    st.link.scroll_code = v.iter().find(|x| x.1 == Emph::Primary).or(v.first()).map(|x| x.0);
    let n = rvas.len();
    let approx = rvas.iter().any(|r| lm.rev.get(r).map(|e| e.kind == 'n' || lm.approximate(e.primary)).unwrap_or(true));
    st.link.status = match (rvas.first(), v.first(), v.last()) {
        (Some(a), Some(l0), Some(l1)) => format!(
            "{} instruction{} from {} -> C line{} {}{}{}",
            n,
            if n == 1 { "" } else { "s" },
            hex(md.image_base + a),
            if v.len() == 1 { "" } else { "s" },
            if l0.0 == l1.0 { (l0.0 + 1).to_string() } else { format!("{}-{}", l0.0 + 1, l1.0 + 1) },
            if approx { " (approximate)" } else { "" },
            // the first mapped line, so a graph-block click shows where it lands
            lm.lines.get(l0.0).map(|l| { let t = l.text.trim(); if t.is_empty() { String::new() } else { format!(":  {}", t.chars().take(60).collect::<String>()) } }).unwrap_or_default()
        ),
        _ => "These instructions are in no C line".into(),
    };
}

/// Faint preview on the other pane for the line / instruction under the pointer.
fn previews(st: &mut FnState, dc: &DecompDoc, da: &DisasmDoc) {
    let Some(lm) = &dc.linemap else { return };
    st.link.preview_asm = match st.link.hover_code_line {
        Some(l) if st.link.asm_items.is_empty() || st.code_sel.is_empty() => {
            let v = lm.insns_of_lines(&[l]);
            items_for(da, &v)
        }
        _ => HashMap::new(),
    };
    st.link.preview_code = match st.link.hover_asm_item.and_then(|i| match da.d.items.get(i) {
        Some(crate::model::disasm::Item::Insn(x)) => Some(x.rva),
        _ => None,
    }) {
        Some(r) if st.link.code_lines.is_empty() || st.asm_sel.is_empty() => lm.lines_of_insns(&[r]).into_iter().collect(),
        _ => HashMap::new(),
    };
}

/// Before drawing: when a view appears that was not on screen, it is to show what the other one showed.
pub fn mode_changed(st: &mut FnState) {
    let has = |m: FnMode, p: Pane| m == FnMode::Split || m == if p == Pane::Code { FnMode::Code } else { FnMode::Asm };
    let old = st.drawn.replace(st.mode);
    let Some(old) = old.filter(|o| *o != st.mode) else { return };
    for (p, other) in [(Pane::Code, Pane::Asm), (Pane::Asm, Pane::Code)] {
        if has(st.mode, p) && !has(old, p) && has(old, other) { st.align = Some(p); }
    }
}

/// Bring view `to` to the place the other one is at: its caret when that is on screen, else what stands a third down
/// (where a jump puts its target, so that going there and back does not wander).
fn align(st: &mut FnState, dc: &DecompDoc, da: &DisasmDoc, to: Pane) {
    let Some(lm) = &dc.linemap else { return };
    let third = |v: &super::core::ViewPlace| (v.row + v.page / 3.0).round() as usize;
    if to == Pane::Asm {
        let rows = CodeSel::new(dc, st.show_hints, &st.collapsed).rows();
        let caret = st.code_sel.caret_line().and_then(|l| rows.iter().position(|&x| x == l)).filter(|&r| st.code_view.shows(r));
        let from = caret.unwrap_or_else(|| third(&st.code_view));
        let hit = rows.iter().skip(from).chain(rows.iter().take(from).rev()).find_map(|&l| {
            if lm.lines.get(l).is_none_or(|x| x.insns.is_empty()) || l == 0 { return None; }
            let v = lm.insns_of_lines(&[l]);
            v.iter().find(|x| x.1).or(v.first()).and_then(|x| da.d.item_covering(x.0))
        });
        st.link.scroll_asm = st.link.scroll_asm.or(hit);
    } else {
        let caret = st.asm_sel.caret_line().filter(|&i| st.asm_view.shows(i));
        let from = caret.unwrap_or_else(|| third(&st.asm_view));
        let hit = da.d.items.iter().skip(from).find_map(|it| match it { crate::model::disasm::Item::Insn(x) => Some(x.rva), _ => None })
            .and_then(|r| { let v = lm.lines_of_insns(&[r]); v.iter().find(|x| x.1 == Emph::Primary).or(v.first()).map(|x| x.0) });
        st.link.scroll_code = st.link.scroll_code.or(hit);
    }
}

/// Called once per frame after the panes are drawn.
pub fn update(st: &mut FnState, md: &ModuleData) {
    if let (Some(r), Some(da)) = (st.pending_addr, st.disasm.ready().cloned()) {
        // "go to an address inside this function": the caret goes to that instruction (and the C lines follow)
        st.pending_addr = None;
        if let Some(i) = da.d.item_covering(r) {
            let sd = AsmSel::new(&da, md, st.bytes_on);
            st.asm_sel.press(&sd, crate::model::textsel::Pos::new(i, 0), 1, false);
            st.sel_item = Some(i);
            st.link.scroll_asm = Some(i);
            st.focus = Pane::Asm;
        }
    }
    let (Some(dc), Some(da)) = (st.decomp.ready().cloned(), st.disasm.ready().cloned()) else { return };
    if let Some(to) = st.align.take() { align(st, &dc, &da, to); }
    let (ck, ak) = (key(&st.code_sel), key(&st.asm_sel));
    let (cc, ac) = (ck != st.link.last_code, ak != st.link.last_asm);
    st.link.last_code = ck;
    st.link.last_asm = ak;
    if cc && (st.focus == Pane::Code || !ac) && st.code_sel.active {
        code_to_asm(st, &dc, &da, md);
    } else if ac && st.asm_sel.active {
        asm_to_code(st, &dc, &da, md);
    }
    previews(st, &dc, &da);
    if st.mode == FnMode::Graph && st.link.status.is_empty() {
        st.link.status = String::new();
    }
}

/// Select every line of the view (Ctrl+A).
pub fn select_all(st: &mut FnState, pane: Pane, md: &ModuleData) {
    match pane {
        Pane::Code => {
            if let Some(dc) = st.decomp.ready().cloned() {
                let sd = CodeSel::new(&dc, st.show_hints, &st.collapsed);
                st.code_sel.select_all(&sd);
            }
        }
        Pane::Asm => {
            if let Some(da) = st.disasm.ready().cloned() {
                let sd = AsmSel::new(&da, md, st.bytes_on);
                // all of this function, not of its neighbours
                let own = da.d.own.clone();
                if own.len() == da.d.items.len() || own.is_empty() { st.asm_sel.select_all(&sd); } else { st.asm_sel.select_lines(&sd, own.start, own.end - 1); }
            }
        }
    }
}

/// Tab: bring the other view up showing what the selection maps to.
pub fn show_in_other(st: &mut FnState, from: Pane, md: &ModuleData) {
    // make sure the mapping is current even if the selection did not change this frame
    st.link.last_code = Default::default();
    st.link.last_asm = Default::default();
    let to = if from == Pane::Code { Pane::Asm } else { Pane::Code };
    match st.mode {
        FnMode::Code | FnMode::Asm | FnMode::Graph => st.mode = if to == Pane::Asm { FnMode::Asm } else { FnMode::Code },
        FnMode::Split => {}
    }
    st.focus = to;
    let _ = md;
}

/// A click on a graph block: select its instruction rows (the C lines follow through `update`).
pub fn select_block(st: &mut FnState, md: &ModuleData, da: &DisasmDoc, first: usize, last: usize) {
    let sd = AsmSel::new(da, md, st.bytes_on);
    let last = last.saturating_sub(1).max(first);
    // skip a leading label row: the block is its instructions
    st.asm_sel.select_lines(&sd, first, last.min(sd.line_count().saturating_sub(1)));
    st.focus = Pane::Asm;
    st.sel_item = Some(first);
}
