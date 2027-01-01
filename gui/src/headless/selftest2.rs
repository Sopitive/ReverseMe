//! Self-test, part 2: the real command line through the real UI code (offscreen): line map, linked selection, selection,
//! Ctrl+C, Copy special bytes against `readstatic`. Everything runs against a scratch annotation store.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::copy::CopyKind;
use crate::app::core::{FnMode, Pane, Screen};
use crate::model::copy_bytes::ByteFmt;
use crate::model::disasm::Item;
use crate::settings::Settings;
use crate::ui::seltext::published;

type Check<'a> = &'a mut dyn FnMut(&str, bool, String);

pub fn run(check: Check, sample: &str, exe_hint: &str) {
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = base.join("proj-selftest2").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-selftest2").to_string_lossy().into_owned();
    s.reverseme_path = exe_hint.to_string();
    s.font_size = 13.0;
    let mut h = Harness::new(base.join("cfg-selftest2"), s, (1400, 860));
    h.core.settings.show_left = false;
    h.core.settings.show_right = false;
    h.core.open_path(sample.to_string());
    if !h.settle(300, |c| matches!(c.screen, Screen::Main(_))) {
        check("part 2: module opens", false, "did not open".into());
        return;
    }
    let pick = h.core.loaded().map(|l| {
        let mut v: Vec<_> = l.md.funcs.iter().filter(|f| f.size >= 90 && f.size <= 700).collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.size));
        v.get(v.len() / 3).map(|f| f.rva).or_else(|| l.md.funcs.first().map(|f| f.rva)).unwrap_or(0)
    });
    let Some(rva) = pick else { return };
    h.do_actions(vec![Action::Goto(rva), Action::SetMode(rva, FnMode::Split)]);
    let ready = h.settle(120, |c| c.loaded().and_then(|l| l.fns.get(&rva)).map(|s| s.decomp.ready().is_some() && s.disasm.ready().is_some()).unwrap_or(false));
    check("part 2: function shows in split view", ready, format!("rva {rva:#x}"));
    if !ready {
        return;
    }
    super::selftest_nearby::hold(&mut h, rva);
    for _ in 0..3 {
        h.frame();
    }
    let (dc, da) = {
        let s = h.core.loaded().unwrap().fns.get(&rva).unwrap();
        (s.decomp.ready().unwrap().clone(), s.disasm.ready().unwrap().clone())
    };
    let Some(lm) = dc.linemap.as_ref() else {
        check("line map present (needs a reverseme with func --linemap)", false, "the command line gave plain C only".into());
        return;
    };
    check("line map present", true, String::new());
    check("line map text equals the decompiled text", lm.text().trim_end() == dc.text.trim_end(), format!("{} vs {} lines", lm.lines.len(), dc.text.lines().count()));
    // real code: every line brings its instructions into view, every instruction its line; the view clicked in stays put
    {
        use crate::app::seldocs::{AsmSel, CodeSel};
        use crate::model::{disasm::Item, textsel::Pos};
        let md = h.core.loaded().unwrap().md.clone();
        let (mut n, mut lost, mut moved) = (0, vec![], vec![]);
        let order = |k: usize, i: usize| i * 37 % k.max(1);   // jump about, not line by line
        for i in 0..dc.lines.len().min(120) {
            let li = order(dc.lines.len(), i);
            if lm.lines.get(li).is_none_or(|x| x.insns.is_empty()) || li == 0 { continue; }
            let st = h.core.loaded().unwrap().fns.get_mut(&rva).unwrap();
            st.focus = crate::app::core::Pane::Code;
            st.code_sel.press(&CodeSel::new(&dc, st.show_hints, &st.collapsed), Pos::new(li, 0), 1, false);
            let was = st.code_view.row;
            h.frame(); h.frame();
            let st = h.core.loaded().unwrap().fns.get(&rva).unwrap();
            let v = lm.insns_of_lines(&[li]);
            let want = v.iter().find(|x| x.1).or(v.first()).and_then(|x| da.d.item_covering(x.0));
            n += 1;
            if want.is_some_and(|w| !st.asm_view.shows(w)) { lost.push(li); }
            if st.code_view.row != was { moved.push(li); }
        }
        for i in 0..da.d.items.len().min(120) {
            let it = order(da.d.items.len(), i);
            let Some(Item::Insn(x)) = da.d.items.get(it) else { continue };
            let st = h.core.loaded().unwrap().fns.get_mut(&rva).unwrap();
            st.focus = crate::app::core::Pane::Asm;
            st.asm_sel.press(&AsmSel::new(&da, &md, st.bytes_on), Pos::new(it, 0), 1, false);
            let was = st.asm_view.row;
            h.frame(); h.frame();
            let st = h.core.loaded().unwrap().fns.get(&rva).unwrap();
            let v = lm.lines_of_insns(&[x.rva]);
            let want = v.iter().find(|x| x.1 == crate::model::linemap::Emph::Primary).or(v.first()).map(|x| x.0);
            n += 1;
            if want.is_some_and(|w| !st.code_view.shows(w)) { lost.push(1_000_000 + it); }
            if st.asm_view.row != was { moved.push(1_000_000 + it); }
        }
        check("split view: each side follows the other and the clicked side stays", n > 10 && lost.is_empty() && moved.is_empty(), format!("{n} places, not shown {lost:?}, moved {moved:?}"));
        let st = h.core.loaded().unwrap().fns.get_mut(&rva).unwrap();
        st.code_sel.clear(); st.asm_sel.clear(); st.link = Default::default(); st.code_view = Default::default(); st.asm_view = Default::default(); st.focus = crate::app::core::Pane::Code;
        h.frame();
    }
    check("line map covers most code lines", lm.stats.code_lines == 0 || lm.stats.mapped_lines * 100 >= lm.stats.code_lines * 85, format!("{}/{}", lm.stats.mapped_lines, lm.stats.code_lines));
    let md = h.core.loaded().unwrap().md.clone();

    // a mapped C line -> its instructions light up in the disassembly
    let li = (1..lm.lines.len()).find(|&i| lm.lines[i].kind == 'e' || lm.lines[i].kind == 'm').unwrap_or(1);
    if let Some(p) = published(&h.ctx, "code").and_then(|g| g.cell_pos(li, dc.lines[li].indent + 1)) {
        h.click(p);
        h.frame();
        let s = h.core.loaded().unwrap().fns.get(&rva).unwrap();
        check("clicking a C line highlights instructions in the disassembly", !s.link.asm_items.is_empty(), s.link.status.clone());
        check("the status bar text names the mapped range", s.link.status.contains("C line"), s.link.status.clone());
    } else {
        check("C line is on screen", false, format!("line {li}"));
    }
    // an instruction -> its C lines
    let ii = da.d.items.iter().position(|it| matches!(it, Item::Insn(x) if lm.rev.get(&x.rva).map(|e| e.kind != 'n').unwrap_or(false)));
    if let Some(ii) = ii {
        if let Some(p) = published(&h.ctx, "asm").and_then(|g| g.cell_pos(ii, 40)) {
            let hist = h.core.loaded().unwrap().history.current();
            h.click(p);
            h.frame();
            let s = h.core.loaded().unwrap().fns.get(&rva).unwrap();
            check("clicking an instruction highlights C lines", !s.link.code_lines.is_empty(), s.link.status.clone());
            check("selection changes do not push history", h.core.loaded().unwrap().history.current() == hist, String::new());
        }
    }
    // drag-select a few C lines and Ctrl+C: the clipboard holds exactly the selected text
    if dc.lines.len() > 6 {
        let (a, b) = (published(&h.ctx, "code").and_then(|g| g.boundary_pos(2, 3)), published(&h.ctx, "code").and_then(|g| g.boundary_pos(4, 7)));
        if let (Some(a), Some(b)) = (a, b) {
            h.drag(a, b);
            let want = {
                let s = h.core.loaded().unwrap().fns.get(&rva).unwrap();
                let d = crate::app::seldocs::CodeSel::new(&dc, s.show_hints, &s.collapsed);
                s.code_sel.text(&d, true)
            };
            let n0 = h.copied.len();
            h.copy_key(false, false);
            check("drag selects text and Ctrl+C copies exactly it", !want.is_empty() && h.copied.len() > n0 && h.copied.last() == Some(&want), format!("{want:?} vs {:?}", h.copied.last()));
        }
    }
    // Copy special bytes of the first three instructions against readstatic
    let insn_rows: Vec<usize> = da.d.items.iter().enumerate().filter(|(_, it)| matches!(it, Item::Insn(_))).map(|(i, _)| i).take(3).collect();
    if insn_rows.len() == 3 {
        let (a, b) = (published(&h.ctx, "asm").and_then(|g| g.boundary_pos(insn_rows[0], 12)), published(&h.ctx, "asm").and_then(|g| g.boundary_pos(insn_rows[2], 30)));
        if let (Some(a), Some(b)) = (a, b) {
            h.drag(a, b);
            h.core.apply(Action::CopySpecial(CopyKind::Bytes(ByteFmt::Spaced), Pane::Asm), &h.ctx.clone());
            let n0 = h.copied.len();
            h.settle(60, |_| false.then_some(()).is_some());
            for _ in 0..200 {
                h.frame();
                if h.copied.len() > n0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            let got = h.copied.get(n0).cloned().unwrap_or_default();
            let n = got.split(' ').filter(|x| !x.is_empty()).count();
            let be = h.core.jobs.be.clone();
            let truth = be.and_then(|be| be.cli(&["readstatic", &md.name, &crate::util::hex(rva), &n.max(1).to_string()], &crate::rm::Cancel::new()).ok()).map(|t| crate::app::misc::parse_hexdump(&t)).unwrap_or_default();
            let want: String = truth.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
            check("Copy special bytes equals readstatic", n >= 3 && got == want, format!("{got:?} vs {want:?}"));
        }
    }
    check("part 2 done", true, String::new());
}
