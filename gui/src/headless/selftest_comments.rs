//! Self-test, comments part: an address comment through the real UI against the real command line -- save, the CLI's
//! `comments` listing, the views, Ctrl+Z / Ctrl+Y, and a reload that reads it back. Writes `<scratch>/comments.png`.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::{FnMode, Screen};
use crate::model::disasm::Item;
use crate::settings::Settings;

type Check<'a> = &'a mut dyn FnMut(&str, bool, String);

pub fn run(check: Check, sample: &str, exe_hint: &str) {
    let base = super::scratch_base();
    let (proj, annot) = (base.join("proj-selftest-cmt"), base.join("annot-selftest-cmt"));
    // a fresh store each run: a comment left by an earlier run would make the checks pass on nothing
    for d in [&proj, &annot, &base.join("cfg-selftest-cmt")] { let _ = std::fs::remove_dir_all(d); let _ = std::fs::create_dir_all(d); }
    let mut s = Settings::default();
    s.project_dir = proj.to_string_lossy().into_owned();
    s.scratch_dir = annot.to_string_lossy().into_owned();
    s.reverseme_path = exe_hint.to_string();
    let mut h = Harness::new(base.join("cfg-selftest-cmt"), s, (1400, 860));
    h.core.settings.show_left = false;
    h.core.open_path(sample.to_string());
    if !h.settle(300, |c| matches!(c.screen, Screen::Main(_))) { check("comments: sample opens", false, "did not open".into()); return; }
    let rva = h.core.loaded().and_then(|l| { let mut v: Vec<_> = l.md.funcs.iter().filter(|f| f.size >= 120 && f.size <= 600).collect(); v.sort_by_key(|f| f.rva); v.get(v.len() / 2).map(|f| f.rva) });
    let Some(fnr) = rva else { return };
    h.do_actions(vec![Action::Goto(fnr), Action::SetMode(fnr, FnMode::Split)]);
    let ready = h.settle(120, |c| c.loaded().and_then(|l| l.fns.get(&fnr)).map(|s| s.decomp.ready().is_some_and(|d| d.linemap.is_some()) && s.disasm.ready().is_some()).unwrap_or(false));
    check("comments: function shows in split view with a line map", ready, format!("{fnr:#x}"));
    if !ready { return; }
    super::selftest_nearby::hold(&mut h, fnr);
    let (name, at) = {
        let l = h.core.loaded().unwrap();
        let st = l.fns.get(&fnr).unwrap();
        let da = st.disasm.ready().unwrap();
        let lm = st.decomp.ready().unwrap().linemap.clone().unwrap();
        // an instruction the line map puts on a C line, so both views show the comment
        let at = da.d.items.iter().filter_map(|it| if let Item::Insn(x) = it { Some(x.rva) } else { None }).find(|r| lm.rev.get(r).is_some_and(|e| e.primary >= 8)).unwrap_or(fnr);   // a body line, so the C view shows it on screen
        (l.md.name.clone(), at)
    };
    let listed = |h: &mut Harness| -> String {
        let be = h.core.jobs.be.clone().unwrap();
        be.cli(&["comments", &name, &format!("0x{fnr:X}"), "--user", "--json"], &crate::rm::Cancel::new()).unwrap_or_default()
    };
    check("comments: none before", !listed(&mut h).contains("selftest comment"), String::new());
    h.do_actions(vec![Action::AddrComment(at, "selftest comment".into())]);
    h.settle(60, saving_done);
    let l1 = listed(&mut h);
    check("comments: saved through the CLI (comments --user lists it)", l1.contains("selftest comment"), l1.chars().take(200).collect());
    check("comments: the module shows it", h.core.loaded().map(|l| l.md.comments.get(&at).map(|c| c.user == "selftest comment").unwrap_or(false)).unwrap_or(false), String::new());
    for _ in 0..3 { h.frame(); }
    h.shot(&base, "comments");
    h.do_actions(vec![Action::Undo]);
    h.settle(60, saving_done);
    let l2 = listed(&mut h);
    check("comments: Ctrl+Z removes it (CLI and view)", !l2.contains("selftest comment") && h.core.loaded().map(|l| !l.md.comments.contains_key(&at)).unwrap_or(false), l2.chars().take(200).collect());
    h.do_actions(vec![Action::Redo]);
    h.settle(60, saving_done);
    check("comments: Ctrl+Y puts it back", listed(&mut h).contains("selftest comment"), String::new());
    // number formats: an operand with a number, shown in decimal
    let nt = {
        let l = h.core.loaded().unwrap();
        let st = l.fns.get(&fnr).unwrap();
        let da = st.disasm.ready().unwrap().clone();
        let sd = crate::app::seldocs::AsmSel::new(&da, &l.md, false);
        da.d.items.iter().enumerate().find_map(|(i, it)| match it {
            Item::Insn(x) => { let row = sd.row(i); row.segs.iter().filter(|s| s.2 == crate::model::asmrow::Seg::Num)
                .find_map(|s| crate::model::numfmt::asm_target(&row, x.rva, s.0).filter(|t| t.value >= 10 && t.shown.starts_with("0x"))).map(|t| (i, t)) }
            _ => None,
        })
    };
    let fmts = |h: &mut Harness| -> String {
        let be = h.core.jobs.be.clone().unwrap();
        be.cli(&["numfmts", &name, "--json"], &crate::rm::Cancel::new()).unwrap_or_default()
    };
    if let Some((ii, t)) = nt.clone() {
        let dec = t.value.to_string();
        h.do_actions(vec![Action::SetNumFmt(fnr, t.clone(), Some(crate::model::numfmt::Fmt::Dec))]);
        h.settle(60, numfmt_done);
        let f1 = fmts(&mut h);
        check("numfmt: saved through the CLI (numfmts lists it)", f1.contains("\"dec\""), f1.chars().take(200).collect());
        let shown = { let l = h.core.loaded().unwrap(); let da = l.fns.get(&fnr).unwrap().disasm.ready().unwrap().clone(); crate::app::seldocs::AsmSel::new(&da, &l.md, false).row(ii).text };
        check("numfmt: the operand shows the decimal", shown.contains(&dec), shown.clone());
        for _ in 0..3 { h.frame(); }
        h.shot(&base, "numfmt");
        h.do_actions(vec![Action::Undo]);
        h.settle(60, numfmt_done);
        check("numfmt: Ctrl+Z puts the default back (CLI)", !fmts(&mut h).contains("\"dec\""), String::new());
        // Ctrl+Z undoes the most recent edit, whatever its kind: the comment made before stays
        let l3 = listed(&mut h);
        check("undo order: the earlier comment is untouched by that Ctrl+Z", l3.contains("selftest comment"), l3.chars().take(200).collect());
        h.do_actions(vec![Action::Redo]);
        h.settle(60, numfmt_done);
    } else {
        check("numfmt: an operand with a hex number in the function", false, format!("{fnr:#x}"));
    }
    h.core.reload_module();
    let back = h.settle(300, |c| c.loaded().map(|l| l.md.comments.get(&at).map(|x| x.user == "selftest comment").unwrap_or(false)).unwrap_or(false));
    check("comments: a reload reads it back from the store", back, format!("{at:#x}"));
    if nt.is_some() {
        let back = h.settle(120, |c| c.loaded().map(|l| !l.md.numfmt.is_empty()).unwrap_or(false));
        check("numfmt: a reload reads it back from the store", back, String::new());
    }
}

/// No number-format write is still running.
fn numfmt_done(c: &mut crate::app::core::Core) -> bool {
    !c.jobs.busy().iter().any(|j| j.label.contains("Saving number format"))
}

/// No comment write is still running.
fn saving_done(c: &mut crate::app::core::Core) -> bool {
    !c.jobs.busy().iter().any(|j| j.label.contains("Saving comment"))
}
