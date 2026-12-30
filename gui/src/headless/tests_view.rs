//! Where the code views stand: kept per function through mode changes and navigation, following each other; and Ctrl+F.
use super::fixture::{self, BASE, FN_RVA, HELPER_RVA};
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::{DecompDoc, DisasmDoc, FnMode, FnState, Pane};
use crate::app::slot::Slot;
use crate::model::lex::{self, Symbols};
use crate::model::{disasm, graph, linemap};
use crate::settings::Settings;
use crate::ui::seltext::published;
use egui::{Event, Key, Modifiers};
use std::sync::Arc;

const N: usize = 400;

/// N statements (C line i + 2), two instructions each (rows 2i + 1, 2i + 2: row 0 is the label).
fn long(rva: u64) -> FnState {
    let mut c = String::from("__int64 __fastcall f(__int64 a1)\n{\n");
    let mut lm = vec![format!(r#"{{"t":"fn","module":"m.dll","rva":"0x{rva:X}","va":"0x{:X}","lines":{},"offset":0,"ranges":[["0x{:X}","0x{:X}"]],"stats":{{}}}}"#, BASE + rva, N + 3, BASE + rva, BASE + rva + N as u64 * 2)];
    let mut rev = vec![];
    let mut asm = String::from("// decompile-native fixture\n__int64 f()\n{\n\nloc_1000:   // +0x0\n");
    lm.push(r#"{"t":"line","n":1,"text":"__int64 __fastcall f(__int64 a1)","kind":"-"}"#.into());
    lm.push(r#"{"t":"line","n":2,"text":"{","kind":"-"}"#.into());
    for i in 0..N {
        let t = format!("  v{} = a1 + {i};", i % 7);
        c.push_str(&t); c.push('\n');
        let (a, b) = (BASE + rva + i as u64 * 2, BASE + rva + i as u64 * 2 + 1);
        lm.push(format!(r#"{{"t":"line","n":{},"text":"{t}","kind":"m","primary":"0x{a:X}","insns":["0x{a:X}","0x{b:X}"]}}"#, i + 3));
        for x in [a, b] { rev.push(format!(r#"{{"va":"0x{x:X}","p":{0},"l":[{0}],"k":"m"}}"#, i + 3)); }
        asm.push_str(&format!("  +0x{:04X}  {:<20} nop\n  +0x{:04X}  {:<20} {}\n", i * 2, "90", i * 2 + 1, "90", if i % 50 == 0 { "leave" } else { "nop" }));
    }
    c.push_str("}\n"); asm.push_str("}\n");
    lm.push(format!(r#"{{"t":"line","n":{},"text":"}}","kind":"-"}}"#, N + 3));
    lm.push(format!(r#"{{"t":"rev","map":[{}]}}"#, rev.join(",")));
    let names = Default::default();
    let sym = Symbols { image_base: BASE, names: &names, image_size: 0x10000, lib_rvas: None };
    let mut st = FnState::new();
    st.decomp_key = st.opts.key();
    st.decomp = Slot::Ready(Arc::new(DecompDoc::new(c.clone(), lex::lex_text(&c, &sym)).with_linemap(Some(linemap::parse(&lm.join("\n"), BASE).unwrap()))));
    let d = disasm::parse(&asm, rva, N as u64 * 2, BASE);
    let cfg = graph::build_cfg(&d);
    assert!(d.items.len() >= N * 2, "{}", d.items.len());
    st.disasm = Slot::Ready(Arc::new(DisasmDoc { d, cfg }));
    st.annot = Slot::Ready(None);
    st
}

fn harness(mode: FnMode) -> Harness {
    let mut s = Settings::default();
    s.reverseme_path = "/nonexistent/reverseme".into();
    let dir = dirs::cache_dir().unwrap_or_default().join("reverseme-gui2").join("unit-tests").join("view");
    s.project_dir = dir.join("proj").to_string_lossy().into_owned();
    s.scratch_dir = dir.join("annot").to_string_lossy().into_owned();
    let mut h = Harness::new(dir.join("cfg"), s, (1400, 800));
    fixture::install(&mut h, mode);
    h.core.dialogs.locate = false;
    let l = h.core.loaded().unwrap();
    for r in [FN_RVA, HELPER_RVA] { let mut st = long(r); st.mode = mode; l.fns.insert(r, st); }
    for _ in 0..4 { h.frame(); }
    h
}
fn st(h: &mut Harness, r: u64) -> &mut FnState { h.core.loaded().unwrap().fns.get_mut(&r).unwrap() }
fn rows(h: &mut Harness, r: u64) -> (f32, f32) { let s = st(h, r); (s.code_view.row, s.asm_view.row) }
fn act(h: &mut Harness, a: Action) { h.do_actions(vec![a]); for _ in 0..3 { h.frame(); } }
fn click(h: &mut Harness, view: &str, line: usize) {
    let p = published(&h.ctx, view).unwrap().cell_pos(line, 3).unwrap_or_else(|| panic!("{view} {line} is not on screen"));
    h.click(p);
    for _ in 0..3 { h.frame(); }
}
fn wheel(h: &mut Harness, view: &str, lines: f32) {
    let at = published(&h.ctx, view).unwrap().area.center();
    h.pointer_move(at);
    h.pending.push(Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta: egui::vec2(0.0, -lines * 16.0), modifiers: Modifiers::NONE });
    for _ in 0..40 { h.frame(); }
}
fn typed(h: &mut Harness, t: &str) { h.pending.push(Event::Text(t.into())); for _ in 0..3 { h.frame(); } }
fn shot(h: &mut Harness, name: &str) { if let Some(d) = std::env::var_os("RM_SHOT_DIR") { h.shot(std::path::Path::new(&d), name); } }

#[test]
fn split_moves_the_other_view_only_when_it_has_to() {
    let mut h = harness(FnMode::Split);
    click(&mut h, "code", 5);
    assert_eq!(rows(&mut h, FN_RVA), (0.0, 0.0), "both are on screen already");
    wheel(&mut h, "code", 200.0);
    let (c, a) = rows(&mut h, FN_RVA);
    assert!(c > 100.0 && a == 0.0, "scrolling alone does not drag the other view along: {c} {a}");
    let line = c as usize + 10;
    click(&mut h, "code", line);
    let item = (line - 2) * 2 + 1;
    let (c2, a2) = rows(&mut h, FN_RVA);
    assert_eq!(c2, c, "the clicked view stays put");
    assert!(st(&mut h, FN_RVA).asm_view.shows(item) && a2 > 100.0, "assembly shows {item}: {a2}");
    shot(&mut h, "view-split-followed");
    // the other way
    wheel(&mut h, "asm", -300.0);
    let (c3, a3) = rows(&mut h, FN_RVA);
    assert_eq!(c3, c2);
    let item = a3 as usize + 6;
    click(&mut h, "asm", item);
    assert_eq!(rows(&mut h, FN_RVA).1, a3);
    assert!(st(&mut h, FN_RVA).code_view.shows((item - 1) / 2 + 2));
    // the next instruction down: its C line is on screen, nothing moves
    let r = rows(&mut h, FN_RVA);
    click(&mut h, "asm", item + 3);
    assert_eq!(rows(&mut h, FN_RVA), r);
}

#[test]
fn a_function_keeps_its_place() {
    let mut h = harness(FnMode::Split);
    wheel(&mut h, "code", 150.0);
    wheel(&mut h, "asm", 60.0);
    let was = rows(&mut h, FN_RVA);
    assert!(was.0 > 50.0 && was.1 > 20.0 && was.0 != was.1);
    // another function starts at its own top, not where this one was; and coming back changes nothing
    act(&mut h, Action::Goto(HELPER_RVA));
    assert_eq!(rows(&mut h, HELPER_RVA), (0.0, 0.0));
    assert_eq!(st(&mut h, HELPER_RVA).mode, FnMode::Split);
    act(&mut h, Action::Back);
    assert_eq!(rows(&mut h, FN_RVA), was);
    // decompiled again (F5, an option): the same place
    let mut text = h.core.settings.font_size;
    text += 3.0; h.core.settings.font_size = text;
    for _ in 0..3 { h.frame(); }
    let now = rows(&mut h, FN_RVA);
    assert!((now.0 - was.0).abs() < 0.6 && (now.1 - was.1).abs() < 0.6, "a larger text keeps the first line: {was:?} {now:?}");
}

#[test]
fn code_assembly_and_split_show_the_same_place() {
    let mut h = harness(FnMode::Code);
    wheel(&mut h, "code", 150.0);
    let code = rows(&mut h, FN_RVA).0;
    assert!(code > 50.0);
    act(&mut h, Action::SetMode(FN_RVA, FnMode::Split));
    let s = rows(&mut h, FN_RVA);
    assert_eq!(s.0, code, "the C does not move");
    assert!((s.1 - code * 2.0).abs() < 40.0 && s.1 > 60.0, "the assembly comes to it: {s:?}");
    for m in [FnMode::Asm, FnMode::Code, FnMode::Asm, FnMode::Code, FnMode::Split, FnMode::Code] { act(&mut h, Action::SetMode(FN_RVA, m)); }
    assert_eq!(rows(&mut h, FN_RVA).0, code, "back and forth does not wander");
    // a caret on screen is what counts
    let line = code as usize + 4;
    click(&mut h, "code", line);
    act(&mut h, Action::SetMode(FN_RVA, FnMode::Asm));
    assert!(st(&mut h, FN_RVA).asm_view.shows((line - 2) * 2 + 1));
}

#[test]
fn a_new_function_opens_in_the_view_in_use() {
    let mut h = harness(FnMode::Split);
    h.core.loaded().unwrap().fns.remove(&HELPER_RVA);
    h.do_actions(vec![Action::Goto(HELPER_RVA)]);
    assert_eq!(st(&mut h, HELPER_RVA).mode, FnMode::Split);
}

#[test]
fn ctrl_f_finds_in_the_code_and_the_assembly_follows() {
    let mut h = harness(FnMode::Split);
    h.key(Key::F, Modifiers::COMMAND);
    h.frame();
    assert!(h.core.loaded().unwrap().find.open && !h.core.settings.show_left, "not the function list");
    typed(&mut h, "+ 37");
    let hits = st(&mut h, FN_RVA).hits.clone().unwrap();
    assert_eq!((hits.code.len(), hits.asm.len()), (11, 0), "37 and 370..379");
    let sel = |h: &mut Harness| st(h, FN_RVA).code_sel.range().map(|r| r.0.line);
    assert_eq!(sel(&mut h), Some(39), "typing goes to the first one");
    h.key(Key::Enter, Modifiers::NONE);
    for _ in 0..3 { h.frame(); }
    assert_eq!(sel(&mut h), Some(372));
    assert!(st(&mut h, FN_RVA).code_view.shows(372) && st(&mut h, FN_RVA).asm_view.shows(370 * 2 + 1));
    shot(&mut h, "view-find");
    h.key(Key::Enter, Modifiers::SHIFT);
    for _ in 0..3 { h.frame(); }
    assert_eq!(sel(&mut h), Some(39), "Shift+Enter goes back");
    h.key(Key::Enter, Modifiers::SHIFT);
    for _ in 0..3 { h.frame(); }
    assert_eq!(sel(&mut h), Some(381), "and round the start");
    h.key(Key::Escape, Modifiers::NONE);
    for _ in 0..2 { h.frame(); }
    assert!(!h.core.loaded().unwrap().find.open && st(&mut h, FN_RVA).hits.is_none());
    assert_eq!((sel(&mut h), h.core.loaded().unwrap().current), (Some(381), Some(FN_RVA)), "Esc only closes the bar");
    h.key(Key::F3, Modifiers::NONE);
    for _ in 0..3 { h.frame(); }
    assert_eq!(sel(&mut h), Some(39), "F3 goes on without opening it by hand");
}

#[test]
fn ctrl_f_searches_the_assembly_when_that_is_in_use_and_takes_the_selected_text() {
    let mut h = harness(FnMode::Split);
    click(&mut h, "asm", 4);
    h.key(Key::F, Modifiers::COMMAND);
    typed(&mut h, "LEAVE");
    assert_eq!(st(&mut h, FN_RVA).focus, Pane::Asm);
    let first = st(&mut h, FN_RVA).asm_sel.range().unwrap().0.line;
    assert_eq!(first, 50 * 2 + 2, "from the caret on");
    assert!(st(&mut h, FN_RVA).asm_view.shows(first) && st(&mut h, FN_RVA).code_view.shows(52));
    h.key(Key::Escape, Modifiers::NONE);
    h.frame();
    // a word selected in the C is what is looked for
    act(&mut h, Action::SetMode(FN_RVA, FnMode::Code));
    let top = st(&mut h, FN_RVA).code_view.row as usize + 3;
    let p = published(&h.ctx, "code").unwrap().cell_pos(top, 3).unwrap();
    h.click(p); h.click(p);
    for _ in 0..3 { h.frame(); }
    h.key(Key::F, Modifiers::COMMAND);
    for _ in 0..2 { h.frame(); }
    assert_eq!(h.core.loaded().unwrap().find.q.text, format!("v{}", (top - 2) % 7));
}

#[test]
fn ctrl_f_opens_what_is_folded_away() {
    let mut h = harness(FnMode::Code);
    fixture::set_c(&mut h, "int f(int a)\n{\n  if ( a )\n  {\n    hidden_call(1);\n  }\n  return 0;\n}\n");
    let fold = st(&mut h, FN_RVA).decomp.ready().unwrap().folds.iter().position(|f| f.is_some_and(|e| e == 5)).unwrap();
    st(&mut h, FN_RVA).collapsed.insert(fold);
    h.frame();
    h.key(Key::F, Modifiers::COMMAND);
    typed(&mut h, "hidden_");
    assert!(st(&mut h, FN_RVA).collapsed.is_empty());
    assert_eq!(st(&mut h, FN_RVA).code_sel.range().unwrap().0.line, 4);
}
