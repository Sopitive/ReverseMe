//! Headless tests of the class views and the assign dialog's logic: real frames are drawn, the CLI is never needed.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::class_state::{AssignDialog, ClassAct, DetailTab};
use crate::app::core::Screen;
use crate::app::slot::Slot;
use crate::app::tabs::{TabKind, TableId};
use crate::model::classes::*;
use crate::model::{Func, ModuleData};
use crate::settings::Settings;
use serde_json::json;
use std::sync::Arc;

fn module() -> ModuleData {
    let funcs: Vec<Func> = (0..12u64).map(|i| Func { rva: 0x1000 + i * 0x40, size: 0x30, name: format!("sub_{:X}", 0x180001000 + i * 0x40), named: false, fan_in: 1, lib: 0 }).collect();
    ModuleData { name: "t.dll".into(), path: "/t.dll".into(), image_base: 0x1_8000_0000, image_size: 0x10000, funcs, ..Default::default() }
}

fn index() -> ClassIndex {
    let fns: Vec<_> = (0..6u64).map(|i| json!({"fn": 0x1000 + i * 0x40, "c": if i < 4 { 0 } else { 1 }, "r": if i == 0 { "ctor" } else { "method" }, "s": -1, "u": 0, "q": "high", "o": "rtti"})).collect();
    ClassIndex::parse(&json!({"classes": [
        {"name":"c_alpha","kind":"class","source":"rtti","confidence":"high","user":false,"primary_vtable":"0x2000","size":0,"members":4,"virtual":2,"ctors":1,"dtors":0,"derived":1,"bases":[]},
        {"name":"c_beta","kind":"class","source":"rtti","confidence":"high","user":false,"primary_vtable":"0x2100","size":0,"members":2,"virtual":1,"ctors":0,"dtors":0,"derived":0,"bases":["c_alpha"]}],
        "functions": fns}))
}

fn detail(ctors: &[u64]) -> ClassDetail {
    let c: Vec<_> = ctors.iter().map(|r| json!({"fn": r, "name": format!("ctor_{r:X}"), "role": "ctor", "source": "ctor-scan", "confidence": "high", "user": false, "evidence": "stores vtable"})).collect();
    let m: Vec<_> = (0..4u64).map(|i| json!({"fn": 0x1000 + i * 0x40, "va": 0x1_8000_1000u64 + i * 0x40, "name": format!("sub_{:X}", 0x1000 + i * 0x40), "size": 48, "role": if i == 0 { "ctor" } else { "virtual" }, "slot": if i == 0 { -1 } else { i as i64 - 1 }, "vtable": "0x2000", "source": "rtti", "confidence": "high", "user": false, "shadowed": false, "override": "new", "evidence": ""})).collect();
    ClassDetail::parse(&json!({"name": "c_alpha", "kind": "class", "source": "rtti", "confidence": "high", "user": false, "rtti": true, "size": 0, "bases": [], "derived": ["c_beta"], "vtables": [{"rva": "0x2000", "va": "0x180002000"}], "methods": m, "ctors": c, "dtors": [], "tree": {"ancestors": [], "root": {"name": "c_alpha", "derived": [{"name": "c_beta", "derived": []}]}}}))
}

fn harness() -> Harness {
    let mut s = Settings::default();
    s.reverseme_path = "/nonexistent/reverseme".into();
    let mut h = Harness::new(std::env::temp_dir().join("rm-gui-class-test-cfg"), s, (1200, 700));
    h.core.jobs.be = None;
    h.core.finish_open(module());
    h.core.dialogs.error = None;
    h.core.dialogs.locate = false;
    let l = h.core.loaded().unwrap();
    l.extra.classes.index = Slot::Ready(Arc::new(index()));
    l.extra.classes.details.insert("c_alpha".into(), Slot::Ready(Arc::new(detail(&[0x1000]))));
    h
}

#[test]
fn the_classes_tab_draws_a_class_with_its_methods_and_tabs() {
    let mut h = harness();
    h.do_actions(vec![Action::OpenTab(TabKind::Table(TableId::Classes))]);
    h.core.loaded().unwrap().extra.classes.selected = Some("c_alpha".into());
    for tab in [DetailTab::Methods, DetailTab::Layout, DetailTab::Hierarchy] {
        h.core.loaded().unwrap().extra.classes.tab = tab;
        for _ in 0..3 {
            h.frame();
        }
    }
    assert!(matches!(h.core.screen, Screen::Main(_)));
    let l = h.core.loaded().unwrap();
    assert_eq!(l.extra.classes.visible.len(), 2, "both classes are listed");
}

#[test]
fn go_to_constructor_one_candidate_opens_it_none_explains_several_ask() {
    let mut h = harness();
    h.core.go_member("c_alpha".into(), true);
    assert_eq!(h.core.loaded().unwrap().current, Some(0x1000), "one candidate: straight there");
    h.core.loaded().unwrap().extra.classes.details.insert("c_alpha".into(), Slot::Ready(Arc::new(detail(&[0x1000, 0x1040]))));
    h.core.go_member("c_alpha".into(), true);
    let ch = h.core.loaded().unwrap().extra.classes.chooser.clone().expect("several candidates: a chooser");
    assert_eq!(ch.2.len(), 2);
    h.frame();
    h.core.loaded().unwrap().extra.classes.chooser = None;
    h.core.loaded().unwrap().extra.classes.details.insert("c_alpha".into(), Slot::Ready(Arc::new(detail(&[]))));
    let before = h.core.toasts.len();
    h.core.go_member("c_alpha".into(), true);
    assert_eq!(h.core.toasts.len(), before + 1, "none: a message says how to set one");
}

#[test]
fn the_assign_dialog_defaults_validates_and_closes_on_apply() {
    let mut h = harness();
    h.do_actions(vec![Action::Goto(0x1000), Action::Class(ClassAct::BeginAssign(vec![]))]);
    let d: &AssignDialog = h.core.loaded().unwrap().extra.classes.assign.as_ref().expect("dialog open for the current function");
    assert_eq!(d.form.fns, vec![0x1000]);
    assert_eq!(d.form.class, "c_alpha", "the function's own class is the default");
    assert_eq!(d.form.role, RoleChoice::Ctor, "and its role");
    h.frame();
    h.core.loaded().unwrap().extra.classes.assign.as_mut().unwrap().form.class = String::new();
    h.frame();
    assert!(!h.core.loaded().unwrap().extra.classes.assign.as_ref().unwrap().error.is_empty(), "an empty class name is refused with a message");
    h.core.loaded().unwrap().extra.classes.assign.as_mut().unwrap().form.class = "c_new".into();
    h.frame();
    assert!(h.core.loaded().unwrap().extra.classes.assign.as_ref().unwrap().error.is_empty());
    let form = h.core.loaded().unwrap().extra.classes.assign.as_ref().unwrap().form.clone();
    h.do_actions(vec![Action::Class(ClassAct::Assign(form))]);
    assert!(h.core.loaded().unwrap().extra.classes.assign.is_none(), "Apply closes the dialog (the write runs in the background)");
}

#[test]
fn multi_select_assigns_all_selected_and_the_list_filters_by_class() {
    let mut h = harness();
    {
        let cs = &mut h.core.loaded().unwrap().extra.classes;
        cs.multi.insert(0x1040);
        cs.multi.insert(0x1080);
    }
    h.do_actions(vec![Action::Class(ClassAct::BeginAssign(vec![0x1040, 0x1080]))]);
    assert_eq!(h.core.loaded().unwrap().extra.classes.assign.as_ref().unwrap().form.fns.len(), 2);
    h.core.loaded().unwrap().extra.classes.assign = None;
    let l = h.core.loaded().unwrap();
    l.extra.classes.list_in_class = 2;
    l.list.dirty = true;
    crate::ui::funclist::refresh(l, false);
    assert_eq!(l.list.visible.len(), 6, "No class: the six functions without a class");
    l.extra.classes.list_in_class = 1;
    l.extra.classes.group_by_class = true;
    l.list.dirty = true;
    crate::ui::funclist::refresh(l, false);
    assert_eq!(l.list.visible.len(), 6, "In a class: the six that have one");
    let first_classes: Vec<String> = l.list.visible.iter().map(|&i| l.extra.classes.index.ready().unwrap().class_of(l.md.funcs[i as usize].rva).unwrap().0.name.clone()).collect();
    assert!(first_classes.windows(2).all(|w| w[0] <= w[1]), "grouped by class");
    for _ in 0..3 {
        h.frame();
    }
}

#[test]
fn undo_prefers_the_newest_of_renames_and_class_changes() {
    let mut h = harness();
    let mut op = ClassOp { label: "assign".into(), module: "t.dll".into(), class: "c_alpha".into(), ..Default::default() };
    op.learn(&json!({"assigned": [{"fn": "0x1040", "previous": []}]}));
    let l = h.core.loaded().unwrap();
    l.extra.classes.undo.push(op);
    l.extra.classes.undo_marks.push(l.undo.len());
    assert!(h.core.class_undo(), "no rename since: the class change is undone first");
    assert!(h.core.loaded().unwrap().extra.classes.undo.is_empty());
    assert_eq!(h.core.loaded().unwrap().extra.classes.redo.len(), 1);
    h.core.loaded().unwrap().undo.push(crate::app::core::RenameOp { rva: 0x1000, old: "a".into(), new: "b".into() });
    assert!(!h.core.class_redo(), "a rename happened since: the class redo no longer applies");
}
