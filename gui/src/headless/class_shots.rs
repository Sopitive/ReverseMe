//! `reverseme-gui --class-shots DIR`: offscreen screenshots of the class views (never opens a window).
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::class_state::ClassAct;
use crate::app::core::Screen;
use crate::app::tabs::{TabKind, TableId};
use crate::settings::{Settings, ThemeChoice};

pub fn run(out: &std::path::Path, module: &str, class: &str, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let base = dirs::cache_dir().unwrap_or_default().join("reverseme-gui");
    let mut s = Settings::default();
    s.project_dir = base.join("proj-class-shots").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-class-shots").to_string_lossy().into_owned();
    std::fs::remove_dir_all(&s.scratch_dir).ok();
    s.font_size = 13.0;
    s.reverseme_path = exe.to_string();
    let mut h = Harness::new(base.join("cfg-class-shots"), s, (1400, 860));
    h.core.settings.theme = ThemeChoice::Dark;
    h.core.open_path(module.to_string());
    if !h.settle(300, |c| matches!(c.screen, Screen::Main(_))) {
        println!("FAIL: module did not open");
        return 1;
    }
    h.do_actions(vec![Action::OpenTab(TabKind::Table(TableId::Classes))]);
    h.settle(300, |c| c.loaded().map(|l| l.extra.classes.index.ready().is_some()).unwrap_or(false));
    h.shot(out, "c01-class-list");
    let cname = class.to_string();
    h.do_actions(vec![Action::Class(ClassAct::Open(cname.clone()))]);
    h.settle(120, |c| c.loaded().and_then(|l| l.extra.classes.details.get(&cname)).map(|d| d.ready().is_some()).unwrap_or(false));
    h.shot(out, "c02-class-methods");
    h.core.loaded().map(|l| l.extra.classes.tab = crate::app::class_state::DetailTab::Layout);
    h.do_actions(vec![Action::Class(ClassAct::Layout(cname.clone()))]);
    h.settle(120, |c| c.loaded().and_then(|l| l.extra.classes.layouts.get(&cname)).map(|d| d.ready().is_some()).unwrap_or(false));
    h.shot(out, "c03-class-layout");
    h.core.loaded().map(|l| l.extra.classes.tab = crate::app::class_state::DetailTab::Hierarchy);
    h.shot(out, "c04-class-hierarchy");
    h.core.loaded().map(|l| l.extra.classes.tab = crate::app::class_state::DetailTab::Methods);
    // a function with a class: the tab header + the Info panel
    let f = h.core.loaded().and_then(|l| l.extra.classes.index.ready().and_then(|ix| ix.fns.iter().find(|(_, f)| ix.classes[f.class].name == cname && f.role == "ctor").map(|(r, _)| *r)));
    if let Some(rva) = f {
        h.do_actions(vec![Action::Goto(rva)]);
        h.settle(60, |c| c.loaded().and_then(|l| l.fns.get(&rva)).map(|s| s.decomp.ready().is_some()).unwrap_or(false));
        h.core.loaded().map(|l| l.extra.classes.mini_open = true);
        h.shot(out, "c05-function-with-class");
        h.do_actions(vec![Action::Class(ClassAct::GotoCtor(cname.clone()))]);
        h.shot(out, "c06-goto-constructor");
    }
    // the assign dialog on a function that has no class
    let g = h.core.loaded().and_then(|l| l.extra.classes.index.ready().and_then(|ix| l.md.funcs.iter().find(|f| f.size > 40 && !ix.fns.contains_key(&f.rva)).map(|f| f.rva)));
    if let Some(rva) = g {
        h.do_actions(vec![Action::Goto(rva), Action::Class(ClassAct::BeginAssign(vec![rva]))]);
        h.core.loaded().map(|l| l.extra.classes.assign.as_mut().map(|d| d.form.class = "c_new_widget".into()));
        h.shot(out, "c07-assign-dialog");
        h.core.loaded().map(|l| l.extra.classes.assign = None);
    }
    h.do_actions(vec![Action::Class(ClassAct::Infer)]);
    h.settle(300, |c| c.loaded().map(|l| l.extra.classes.infer.proposals.ready().is_some()).unwrap_or(false));
    h.shot(out, "c08-infer-proposals");
    h.core.loaded().map(|l| l.extra.classes.infer.open = false);
    h.core.loaded().map(|l| l.list.chips.named = false);
    h.core.loaded().map(|l| {
        l.extra.classes.group_by_class = true;
        l.list.dirty = true;
        l.active = l.tabs.iter().position(|t| matches!(t, TabKind::Function(_))).unwrap_or(0);
    });
    h.shot(out, "c09-function-list-by-class");
    h.core.settings.theme = ThemeChoice::Light;
    h.do_actions(vec![Action::Class(ClassAct::Open(cname))]);
    h.shot(out, "c10-light");
    0
}
