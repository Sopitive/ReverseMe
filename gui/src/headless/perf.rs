//! `--perf MODULE`: times the open, the 100k-row list path and per-frame cost.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::Screen;
use crate::settings::Settings;
use std::time::Instant;

pub fn run(module: &str, exe: &str) -> i32 {
    let base = dirs::cache_dir().unwrap_or_default().join("reverseme-gui");
    let mut s = Settings::default();
    s.project_dir = base.join("proj-perf").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-perf").to_string_lossy().into_owned();
    s.reverseme_path = exe.to_string();
    let mut h = Harness::new(base.join("cfg-perf"), s, (1400, 860));
    let t = Instant::now();
    h.core.open_path(module.to_string());
    h.settle(1800, |c| matches!(c.screen, Screen::Main(_)));
    println!("open (index + function table): {:.2} s", t.elapsed().as_secs_f32());
    let n = h.core.loaded().map(|l| l.md.funcs.len()).unwrap_or(0);
    println!("functions: {n}");
    let t = Instant::now();
    h.settle(600, |c| c.loaded().map(|l| l.md.attribution_ready).unwrap_or(false));
    println!("library attribution ready after: {:.2} s", t.elapsed().as_secs_f32());
    let t = Instant::now();
    for _ in 0..30 {
        h.frame();
    }
    println!("frame (full UI incl. tessellate+raster, 1400x860): {:.1} ms", t.elapsed().as_secs_f32() * 1000.0 / 30.0);
    let t = Instant::now();
    if let Some(l) = h.core.loaded() {
        l.list.text = "sub_1".into();
        l.list.dirty = true;
        crate::ui::funclist::refresh(l, false);
        println!("filter 'sub_1' -> {} rows in {:.1} ms", l.list.visible.len(), t.elapsed().as_secs_f32() * 1000.0);
        for (sort, name) in [(crate::model::funcs::Sort::Size, "size"), (crate::model::funcs::Sort::Name, "name"), (crate::model::funcs::Sort::FanIn, "fan-in")] {
            let t = Instant::now();
            l.list.text.clear();
            l.list.sort = sort;
            l.list.dirty = true;
            crate::ui::funclist::refresh(l, true);
            println!("sort by {name} (hide library): {:.1} ms", t.elapsed().as_secs_f32() * 1000.0);
        }
        let t = Instant::now();
        l.list.sort = crate::model::funcs::Sort::Library;
        l.list.dirty = true;
        crate::ui::funclist::refresh(l, false);
        println!("Group by library: {} sections, {} items in {:.1} ms", l.list.grouped.iter().filter(|r| matches!(r, crate::model::funcs::GroupRow::Header { .. })).count(), l.list.grouped.len(), t.elapsed().as_secs_f32() * 1000.0);
    }
    let t = Instant::now();
    for _ in 0..30 {
        h.frame();
    }
    println!("frame while grouped (full UI incl. tessellate+raster, 1400x860): {:.1} ms", t.elapsed().as_secs_f32() * 1000.0 / 30.0);
    let rva = h.core.loaded().and_then(|l| l.md.funcs.iter().filter(|f| f.size > 800 && !f.is_lib()).nth(3).map(|f| f.rva)).unwrap_or(0);
    let t = Instant::now();
    h.do_actions(vec![Action::Goto(rva)]);
    h.settle(300, |c| c.loaded().and_then(|l| l.fns.get(&rva)).map(|s| s.decomp.ready().is_some() && s.disasm.ready().is_some()).unwrap_or(false));
    println!("open a function (decompile + disasm + side data): {:.2} s", t.elapsed().as_secs_f32());
    let t = Instant::now();
    h.settle(300, |c| c.loaded().and_then(|l| l.fns.get(&rva)).map(|s| s.xrefs.ready().is_some() && s.callers.ready().is_some()).unwrap_or(false));
    println!("side panels loaded +{:.2} s", t.elapsed().as_secs_f32());
    let t = Instant::now();
    for _ in 0..20 {
        h.frame();
    }
    println!("frame with function open: {:.1} ms", t.elapsed().as_secs_f32() * 1000.0 / 20.0);
    0
}
