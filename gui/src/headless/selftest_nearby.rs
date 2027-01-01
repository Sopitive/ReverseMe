//! Self-test: scrolling the disassembly of a real program from one function into the ones around it.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::copy::CopyKind;
use crate::app::core::{DisasmDoc, FnMode, FnState, Pane, Screen};
use crate::app::slot::Slot;
use crate::model::copy_bytes::ByteFmt;
use crate::model::disasm::{Disasm, Item};
use crate::model::graph;
use crate::settings::Settings;
use crate::ui::seltext::published;
use std::sync::Arc;

/// Keep a function's list to the function itself (for tests that count its rows).
pub fn hold(h: &mut Harness, rva: u64) {
    let Some(l) = h.core.loaded() else { return };
    let base = l.md.image_base;
    let Some(st) = l.fns.get_mut(&rva) else { return };
    let Some(d) = st.disasm.ready().cloned() else { return };
    let mut n = Disasm::from_items(d.d.items[d.d.own.clone()].to_vec(), base);
    (n.start_rva, n.size, n.first, n.last, n.at_start, n.at_end) = (rva, d.d.size, rva, rva, true, true);
    st.grown.cancel();
    st.grown = Slot::Empty;
    let cfg = graph::build_cfg(&n);
    st.disasm = Slot::Ready(Arc::new(DisasmDoc { d: n, cfg }));
    st.asm_view.put(0.0);
}

fn st(h: &mut Harness, r: u64) -> Option<&mut FnState> { h.core.loaded()?.fns.get_mut(&r) }
fn wheel(h: &mut Harness, lines: f32) {
    let Some(at) = published(&h.ctx, "asm").map(|p| p.area.center()) else { return };
    h.pointer_move(at);
    h.pending.push(egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta: egui::vec2(0.0, -lines * 16.0), modifiers: egui::Modifiers::NONE });
    for _ in 0..12 { h.frame(); }
}

pub fn run(check: &mut dyn FnMut(&str, bool, String), sample: &str, exe_hint: &str) {
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = base.join("proj-selftest2").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-selftest2").to_string_lossy().into_owned();
    s.reverseme_path = exe_hint.to_string();
    let mut h = Harness::new(base.join("cfg-selftest-nearby"), s, (1300, 800));
    h.core.open_path(sample.to_string());
    if !h.settle(300, |c| matches!(c.screen, Screen::Main(_))) { check("nearby: module opens", false, String::new()); return; }
    let md = h.core.loaded().unwrap().md.clone();
    let fns: Vec<u64> = md.funcs.iter().map(|f| f.rva).collect();
    let at = fns.len() / 2;
    let rva = fns[at];
    h.do_actions(vec![Action::Goto(rva), Action::SetMode(rva, FnMode::Split)]);
    let quiet = |c: &mut crate::app::core::Core, r: u64| c.loaded().and_then(|l| l.fns.get(&r)).is_some_and(|s| s.disasm.ready().is_some_and(|d| !s.grown.is_loading() && crate::app::nearby::wanted(s, d).is_none()));
    let t = std::time::Instant::now();
    let ok = h.settle(60, |c| quiet(c, rva));
    check("nearby: functions before and after are added", ok, format!("{:?}", t.elapsed()));
    // the function opened is what one sees first
    let top = |h: &mut Harness| { let s = st(h, rva).unwrap(); let d = s.disasm.ready().unwrap().clone(); d.d.rva_at(s.asm_view.row.round() as usize) };
    check("nearby: the view still begins with the function that was opened", top(&mut h) == Some(rva), format!("{:X?}, not {rva:X}", top(&mut h)));
    for (name, dir) in [("down", 1.0f32), ("up", -1.0)] {
        let (from, t) = (st(&mut h, rva).unwrap().asm_view.row, std::time::Instant::now());
        let mut went = 0.0f32;
        let mut slowest = std::time::Duration::ZERO;
        let goal = if dir > 0.0 { 4000.0 } else { 8000.0 };
        while went < goal && t.elapsed().as_secs() < 40 {
            let (a, n0) = { let s = st(&mut h, rva).unwrap(); (s.asm_view.row, s.disasm.ready().unwrap().d.own.start as f32) };
            let f = std::time::Instant::now();
            wheel(&mut h, 120.0 * dir);
            slowest = slowest.max(f.elapsed() / 12);
            h.settle(20, |c| quiet(c, rva));
            let (b, n1) = { let s = st(&mut h, rva).unwrap(); (s.asm_view.row, s.disasm.ready().unwrap().d.own.start as f32) };
            let d = ((b - n1) - (a - n0)) * dir;
            if d < 1.0 { break; }
            went += d;
        }
        let d = st(&mut h, rva).unwrap().disasm.ready().unwrap().clone();
        let end = if dir > 0.0 { d.d.at_end } else { d.d.at_start };
        check(&format!("nearby: scrolling {name} goes on over many functions"), went >= goal || end, format!("{went} rows from {from}, end {end}, slowest frame {slowest:?}, {:?}", t.elapsed()));
    }
    let d = st(&mut h, rva).unwrap().disasm.ready().unwrap().clone();
    let v: Vec<u64> = d.d.insns().map(|x| x.rva).collect();
    check("nearby: every address once, in order", v.windows(2).all(|w| w[0] < w[1]), format!("{} instructions, {:X?}", v.len(), v.windows(2).find(|w| w[0] >= w[1])));
    let heads: Vec<u64> = d.d.items.iter().filter_map(|i| if let Item::Head(r) = i { Some(*r) } else { None }).collect();
    let i0 = fns.iter().position(|f| *f == heads[0]).unwrap_or(0);
    check("nearby: no function is left out", heads == fns[i0..i0 + heads.len()], format!("{} functions", heads.len()));
    // a click in another function: the C follows, the rows stay
    let (row, page) = { let s = st(&mut h, rva).unwrap(); (s.asm_view.row.ceil() as usize, s.asm_view.page as usize) };
    let hit = (row + 2..row + page - 2).find_map(|i| match &d.d.items[i] { Item::Insn(x) => md.containing(x.rva).filter(|f| f.rva != rva).map(|f| (i, x.rva, f.rva)), _ => None });
    let Some((i, ins, other)) = hit else { check("nearby: another function is on screen", false, String::new()); return };
    let p = published(&h.ctx, "asm").and_then(|p| p.cell_pos(i, 2));
    if let Some(p) = p { h.click(p); }
    for _ in 0..4 { h.frame(); }
    let cur = h.core.loaded().unwrap().current;
    let now = st(&mut h, other).and_then(|s| { let d = s.disasm.ready()?.clone(); let i = s.asm_sel.caret_line()?; Some((i, d.d.rva_at(i)?)) });
    let same = now.is_some_and(|(i, r)| r == ins && published(&h.ctx, "asm").and_then(|q| q.cell_pos(i, 2)).zip(p).is_some_and(|(a, b)| (a.y - b.y).abs() < 2.0));
    check("nearby: a click goes to that function and the rows stay", cur == Some(other) && same, format!("{cur:X?} {now:X?}"));
    let c = h.settle(60, |c| c.loaded().and_then(|l| l.fns.get(&other)).is_some_and(|s| s.decomp.ready().is_some()));
    check("nearby: its C is there", c, String::new());
    h.shot(&base, "nearby");
    // bytes of a selection over two functions
    h.settle(20, |c| quiet(c, other));
    let md2 = md.clone();
    let want = {
        let s = st(&mut h, other).unwrap();
        let d = s.disasm.ready().unwrap().clone();
        let a = d.d.own.end.saturating_sub(2);
        let b = d.d.items.iter().enumerate().skip(d.d.own.end).find_map(|(i, it)| matches!(it, Item::Insn(_)).then_some(i));
        b.map(|b| { s.asm_sel.select_lines(&crate::app::seldocs::AsmSel::new(&d, &md2, true), a, b); d.d.items[a..=b].iter().filter_map(|i| if let Item::Insn(x) = i { Some(x.clone()) } else { None }).collect::<Vec<_>>() })
    };
    if let Some(want) = want {
        let n0 = h.copied.len();
        h.do_actions(vec![Action::CopySpecial(CopyKind::Bytes(ByteFmt::Spaced), Pane::Asm)]);
        for _ in 0..200 { h.frame(); if h.copied.len() > n0 { break; } std::thread::sleep(std::time::Duration::from_millis(30)); }
        let got = h.copied.get(n0).cloned().unwrap_or_default().to_uppercase();
        let ok = want.iter().filter(|x| !x.bytes.ends_with("..")).all(|x| got.contains(&x.bytes.to_uppercase())) && !got.is_empty();
        check("nearby: bytes are copied from both functions", ok, format!("{got:?}, {} instructions", want.len()));
    }
}
