//! Self-test, names from outside: another process names a function while the app shows a caller of it. The list, the lookup and the
//! code on screen follow by themselves, and the code is never taken away meanwhile.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::{FnMode, Screen};
use crate::settings::Settings;

type Check<'a> = &'a mut dyn FnMut(&str, bool, String);

pub fn run(check: Check, sample: &str, exe_hint: &str) {
    let base = super::scratch_base();
    let (proj, annot) = (base.join("proj-selftest-names"), base.join("annot-selftest-names"));
    for d in [&proj, &annot, &base.join("cfg-selftest-names")] { let _ = std::fs::remove_dir_all(d); let _ = std::fs::create_dir_all(d); }
    let mut s = Settings::default();
    s.project_dir = proj.to_string_lossy().into_owned();
    s.scratch_dir = annot.to_string_lossy().into_owned();
    s.store_mode = crate::settings::StoreMode::Scratch;
    s.reverseme_path = exe_hint.to_string();
    let mut h = Harness::new(base.join("cfg-selftest-names"), s, (1400, 860));
    h.core.open_path(sample.to_string());
    if !h.settle(300, |c| matches!(c.screen, Screen::Main(_))) { check("names: sample opens", false, "did not open".into()); return; }
    // a function whose code calls an unnamed one
    let small: Vec<u64> = h.core.loaded().map(|l| l.md.funcs.iter().filter(|f| f.size >= 60 && f.size <= 400).map(|f| f.rva).take(40).collect()).unwrap_or_default();
    let mut found = None;
    for f in small {
        h.do_actions(vec![Action::Goto(f), Action::SetMode(f, FnMode::Code)]);
        h.settle(60, |c| c.loaded().and_then(|l| l.fns.get(&f)).is_some_and(|s| s.decomp.ready().is_some()));
        let Some(l) = h.core.loaded() else { return };
        let Some(d) = l.fns.get(&f).and_then(|s| s.decomp.ready()) else { continue };
        let callee = l.md.funcs.iter().find(|g| g.rva != f && !g.named && g.name.len() > 6 && d.text.contains(&format!("{}(", g.name))).map(|g| (g.rva, g.name.clone()));
        if let Some((g, old)) = callee { found = Some((f, g, old, l.md.name.clone())); break; }
    }
    let Some((f, g, old, module)) = found else { check("names: a caller of an unnamed function", false, "none in the first 40".into()); return };
    // (the type database coming in re-decompiles once: not what is looked at here)
    h.settle(120, |c| c.jobs.busy().is_empty());
    for (i, name) in ["named_by_an_agent", "named_again", "named_a_third_time"].into_iter().enumerate() {
        // the command line on its own, as an agent runs it
        let out = std::process::Command::new(&h.core.jobs.be.as_ref().unwrap().env.exe).args(["label", &module, &format!("0x{g:X}"), name])
            .env("REVERSEME_ANNOT_DIR", &annot).env("REVERSEME_ROOT", &proj).output();
        check(&format!("names: another process names it ({name})"), out.as_ref().is_ok_and(|o| o.status.success()), format!("{out:?}"));
        let t = std::time::Instant::now();
        let (mut blank, mut done) = (false, false);
        while t.elapsed().as_secs() < 30 && !done {
            h.frame();
            let Some(l) = h.core.loaded() else { return };
            match l.fns.get(&f).and_then(|s| s.decomp.ready()) { Some(d) => done = d.text.contains(&format!("{name}(")), None => blank = true }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let ms = t.elapsed().as_millis();
        check(&format!("names: the code on screen shows {name} by itself"), done, format!("{ms} ms"));
        check("names: the code never went away", !blank, String::new());
        let l = h.core.loaded().unwrap();
        check("names: list and lookup follow", l.md.name_of(g) == name && l.names.get(name) == Some(&g) && !l.names.contains_key(&old), l.md.name_of(g));
        if i == 0 { h.shot(&base, "names"); }
    }
}

/// On a big file nothing has been analysed of: code is there at once, and the complete text takes its place by itself.
/// `RM_TEST_ENGINE=... RM_TEST_FILE=... RM_TEST_RVA=... cargo test -- --ignored a_first_version`
#[test]
#[ignore]
fn a_first_version_then_the_complete_one() {
    let var = |n: &str| std::env::var(n).unwrap();
    let rva = u64::from_str_radix(var("RM_TEST_RVA").trim_start_matches("0x"), 16).unwrap();
    let base = super::scratch_base();
    let (proj, annot) = (base.join("proj-preview"), base.join("annot-preview"));
    for d in [&proj, &annot, &base.join("cfg-preview")] { let _ = std::fs::remove_dir_all(d); std::fs::create_dir_all(d).unwrap(); }
    let mut s = Settings::default();
    s.project_dir = proj.to_string_lossy().into_owned();
    s.scratch_dir = annot.to_string_lossy().into_owned();
    s.store_mode = crate::settings::StoreMode::Scratch;
    s.reverseme_path = var("RM_TEST_ENGINE");
    let mut h = Harness::new(base.join("cfg-preview"), s, (1400, 860));
    h.core.open_path(var("RM_TEST_FILE"));
    assert!(h.settle(300, |c| matches!(c.screen, Screen::Main(_))));
    let t = std::time::Instant::now();
    h.do_actions(vec![Action::Goto(rva), Action::SetMode(rva, FnMode::Code)]);
    assert!(h.settle(60, |c| c.loaded().and_then(|l| l.fns.get(&rva)).is_some_and(|s| s.decomp.ready().is_some())));
    let first = h.core.loaded().unwrap().fns[&rva].decomp.ready().unwrap().clone();
    println!("first text after {} ms, a first version: {}, {} lines", t.elapsed().as_millis(), first.preview, first.lines.len());
    h.shot(&base, "preview");
    let mut blank = false;
    while h.core.loaded().unwrap().fns[&rva].decomp.ready().is_some_and(|d| d.preview) && t.elapsed().as_secs() < 200 {
        h.frame();
        blank |= h.core.loaded().unwrap().fns[&rva].decomp.ready().is_none();
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let last = h.core.loaded().unwrap().fns[&rva].decomp.ready().unwrap().clone();
    println!("complete after {} ms, {} lines, same text: {}", t.elapsed().as_millis(), last.lines.len(), last.text == first.text);
    h.shot(&base, "complete");
    assert!(!last.preview && !blank);
}

/// This part of the self-test alone: `RM_TEST_ENGINE=... RM_TEST_FILE=...`
#[test]
#[ignore]
fn names_from_outside() {
    let mut bad = vec![];
    run(&mut |n: &str, ok: bool, i: String| { println!("{} {n}: {i}", if ok { "PASS" } else { "FAIL" }); if !ok { bad.push(n.to_string()); } },
        &std::env::var("RM_TEST_FILE").unwrap(), &std::env::var("RM_TEST_ENGINE").unwrap());
    assert!(bad.is_empty(), "{bad:?}");
}
