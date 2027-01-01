//! Scrolling the disassembly on into the functions around the one shown.
use super::fixture::{self, BASE};
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::{DisasmDoc, FnMode, FnState, Grown, Pane};
use crate::app::slot::Slot;
use crate::model::disasm::{self, Item};
use crate::model::{graph, nearby, Func};
use crate::settings::Settings;
use crate::ui::seltext::published;
use std::sync::Arc;

const MID: u64 = 0x1280;

/// 20 instructions and a jump to the last one.
fn raw(r: u64) -> String {
    let mut s = format!("int f()\n{{\n\nloc_{r:X}:   // +0x0\n  +0x0000  eb 14   jmp 0x{:x}\n", BASE + r + 22);
    for i in 2..22 { s.push_str(&format!("  +0x{i:04X}  90   nop\n")); }
    s + &format!("\nloc_{:X}:   // +0x16\n  +0x0016  c3   ret\n}}\n", r + 22)
}
fn doc(d: disasm::Disasm) -> Arc<DisasmDoc> { let cfg = graph::build_cfg(&d); Arc::new(DisasmDoc { d, cfg }) }
fn state(r: u64, mode: FnMode) -> FnState {
    let mut s = FnState::new();
    s.mode = mode;
    s.disasm = Slot::Ready(doc(disasm::parse(&raw(r), r, 23, BASE)));
    s.annot = Slot::Ready(None);
    s
}
fn harness(name: &str) -> Harness {
    let mut s = Settings::default();
    s.reverseme_path = "/nonexistent/reverseme".into();
    let dir = dirs::cache_dir().unwrap_or_default().join("reverseme-gui2").join("unit-tests").join(name);
    s.project_dir = dir.join("proj").to_string_lossy().into_owned();
    s.scratch_dir = dir.join("annot").to_string_lossy().into_owned();
    let mut h = Harness::new(dir.join("cfg"), s, (1200, 700));
    fixture::install(&mut h, FnMode::Asm);
    h.core.dialogs.locate = false;
    let l = h.core.loaded().unwrap();
    let mut md = (*l.md).clone();
    md.funcs = (0..40).map(|i| Func { rva: 0x1000 + i * 0x20, size: 23, name: format!("fn_{i}"), named: true, fan_in: 0, lib: 0 }).collect();
    l.md = Arc::new(md);
    l.fns.clear();
    l.fns.insert(MID, state(MID, FnMode::Asm));
    l.tabs = vec![crate::app::tabs::TabKind::Function(MID)];
    l.current = Some(MID);
    l.history.push(MID);
    for _ in 0..4 { h.frame(); }
    h
}
fn st(h: &mut Harness, r: u64) -> &mut FnState { h.core.loaded().unwrap().fns.get_mut(&r).unwrap() }
/// What the job would bring (there is no command line in the tests).
fn grow(h: &mut Harness, r: u64, up: bool) {
    let md = h.core.loaded().unwrap().md.clone();
    let from = st(h, r).disasm.ready().unwrap().clone();
    let src = nearby::Source { raw: &|r| Ok(raw(r)), bytes: &|_, n| Some(vec![0xCC; n as usize]) };
    let (d, shift) = nearby::grow(&from.d, &md, up, &src).unwrap();
    st(h, r).grown = Slot::Ready(Grown { from, to: doc(d), shift });
    for _ in 0..4 { h.frame(); }
}
fn top(h: &mut Harness, r: u64) -> (f32, String) {
    let s = st(h, r);
    let d = s.disasm.ready().unwrap();
    (s.asm_view.row.fract(), format!("{:?}", d.d.items[s.asm_view.row.round() as usize]).chars().take(60).collect())
}

#[test]
fn rows_on_screen_stay_when_functions_come_in_front() {
    let mut h = harness("nearby1");
    let p = published(&h.ctx, "asm").unwrap().cell_pos(6, 3).unwrap();
    h.click(p);
    for _ in 0..3 { h.frame(); }
    let rva = |s: &FnState| s.disasm.ready().unwrap().d.rva_at(s.asm_sel.caret_line().unwrap());
    let (t, at) = (top(&mut h, MID), rva(st(&mut h, MID)));
    // the app asks for what is below first, so a short function has rows to fill the page with
    let s = st(&mut h, MID);
    s.grown = Slot::Empty;   // (the app's own try failed: no command line here)
    assert_eq!(crate::app::nearby::wanted(s, &s.disasm.ready().unwrap().clone()), Some(false));
    grow(&mut h, MID, false);
    assert_eq!(top(&mut h, MID), t);
    grow(&mut h, MID, true);
    let s = st(&mut h, MID);
    assert!(s.asm_view.row > 100.0, "the earlier functions are above: {}", s.asm_view.row);
    assert_eq!(rva(s), at, "the caret is on the same instruction");
    assert_eq!(top(&mut h, MID), t, "and nothing moved on screen");
    let d = st(&mut h, MID).disasm.ready().unwrap().clone();
    assert_eq!(d.d.items.iter().filter(|i| matches!(i, Item::Head(_))).count(), 40);
    assert!(d.cfg.blocks.len() == 2 && d.cfg.blocks[0].start_rva == MID && d.cfg.blocks.iter().all(|b| d.d.own.contains(&b.first)), "the graph is of this function only");
    h.do_actions(vec![Action::SelectAll(Pane::Asm)]);
    assert_eq!(st(&mut h, MID).asm_sel.lines().count(), d.d.own.len(), "select all: this function");
}

#[test]
fn a_list_made_from_an_older_one_is_not_taken() {
    let mut h = harness("nearby2");
    let other = doc(disasm::parse(&raw(MID), MID, 23, BASE));
    let n = st(&mut h, MID).disasm.ready().unwrap().d.items.len();
    st(&mut h, MID).grown = Slot::Ready(Grown { from: other.clone(), to: doc(disasm::parse(&raw(0x1000), 0x1000, 23, BASE)), shift: 9 });
    for _ in 0..3 { h.frame(); }
    let s = st(&mut h, MID);
    assert!(s.disasm.ready().unwrap().d.items.len() == n && s.disasm.ready().unwrap().d.first == MID && s.asm_view.row == 0.0);
}

#[test]
fn a_click_in_a_neighbour_goes_there_without_moving_the_view() {
    let mut h = harness("nearby3");
    grow(&mut h, MID, false);
    grow(&mut h, MID, true);
    let r = st(&mut h, MID).asm_view.row;
    st(&mut h, MID).asm_view.put(r + 15.0);
    for _ in 0..3 { h.frame(); }
    let to = MID + 0x20;
    let d = st(&mut h, MID).disasm.ready().unwrap().clone();
    let row = d.d.by_rva[&(to + 4)];
    let p = published(&h.ctx, "asm").unwrap().cell_pos(row, 3).expect("the next function is on screen");
    let before = st(&mut h, MID).asm_view.row;
    h.click(p);
    for _ in 0..4 { h.frame(); }
    let l = h.core.loaded().unwrap();
    assert_eq!((l.current, l.active, l.tabs.len()), (Some(to), 0, 1), "the tab shows the other function");
    let s = st(&mut h, to);
    assert_eq!((s.asm_view.row, s.asm_sel.caret_line(), s.mode), (before, Some(row), FnMode::Asm));
    let d2 = s.disasm.ready().unwrap().clone();
    assert!(d2.cfg.blocks[0].start_rva == to && d2.d.rva_at(d2.d.own.start) == Some(to));
    assert_eq!(published(&h.ctx, "asm").unwrap().cell_pos(row, 3), Some(p), "the clicked row is still under the pointer");
    // and back: the function that was left, which does not jump away again
    h.do_actions(vec![Action::Back]);
    for _ in 0..4 { h.frame(); }
    assert_eq!(h.core.loaded().unwrap().current, Some(MID));
    assert!(st(&mut h, MID).asm_sel.caret_line().is_none());
}

#[test]
fn the_keyboard_goes_into_the_next_function_and_dragging_does_not() {
    let mut h = harness("nearby4");
    grow(&mut h, MID, false);
    let end = st(&mut h, MID).disasm.ready().unwrap().d.own.end;
    let p = published(&h.ctx, "asm").unwrap().cell_pos(end - 1, 3).unwrap();
    h.click(p);
    for _ in 0..2 { h.frame(); }
    let sel_to = st(&mut h, MID).disasm.ready().unwrap().d.by_rva[&(MID + 0x24)];
    // a selection that reaches into the neighbour is a selection, not a step
    let d = st(&mut h, MID).disasm.ready().unwrap().clone();
    let md = h.core.loaded().unwrap().md.clone();
    st(&mut h, MID).asm_sel.select_lines(&crate::app::seldocs::AsmSel::new(&d, &md, true), end - 1, sel_to);
    for _ in 0..3 { h.frame(); }
    assert_eq!(h.core.loaded().unwrap().current, Some(MID));
    h.click(p);
    for _ in 0..8 { h.key(egui::Key::ArrowDown, egui::Modifiers::NONE); for _ in 0..3 { h.frame(); } if h.core.loaded().unwrap().current != Some(MID) { break; } }
    assert_eq!(h.core.loaded().unwrap().current, Some(MID + 0x20));
}
