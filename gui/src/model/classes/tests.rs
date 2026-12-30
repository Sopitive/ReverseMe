//! Headless tests of the class view-model: the list, a class's members, and the assign dialog's plan and undo.
use super::*;
use serde_json::json;

fn sample_index() -> ClassIndex {
    ClassIndex::parse(&json!({
        "classes": [
            {"name":"c_base","kind":"class","source":"rtti","confidence":"high","user":false,"primary_vtable":"0x1000","size":0,"members":5,"virtual":3,"ctors":1,"dtors":1,"derived":1,"bases":[]},
            {"name":"c_derived","kind":"class","source":"rtti","confidence":"high","user":false,"primary_vtable":"0x1100","size":0,"members":9,"virtual":4,"ctors":1,"dtors":0,"derived":0,"bases":["c_base"]},
            {"name":"cls_3188","kind":"class","source":"ctor-scan","confidence":"low","user":false,"primary_vtable":"0x3188","size":0,"members":2,"virtual":0,"ctors":0,"dtors":0,"derived":0,"bases":[]},
            {"name":"c_mine","kind":"class","source":"user","confidence":"high","user":true,"primary_vtable":"","size":64,"members":1,"virtual":0,"ctors":0,"dtors":0,"derived":0,"bases":[]}
        ],
        "functions": [
            {"fn": 4096, "c": 0, "r": "ctor", "s": -1, "u": 0, "q": "high", "o": "ctor-scan"},
            {"fn": 4200, "c": 1, "r": "virtual", "s": 2, "u": 1, "q": "high", "o": "user"},
            {"fn": 9999, "c": 77, "r": "method", "s": -1, "u": 0, "q": "low", "o": "call"}
        ]
    }))
}

#[test]
fn index_parses_classes_and_function_map() {
    let ix = sample_index();
    assert_eq!(ix.classes.len(), 4);
    assert_eq!(ix.classes[0].vtable, 0x1000);
    assert_eq!(ix.classes[3].size, 64);
    assert_eq!(ix.fns.len(), 2, "a function pointing at a class that is not in the list is dropped");
    let (c, f) = ix.class_of(4200).unwrap();
    assert_eq!((c.name.as_str(), f.role.as_str(), f.slot, f.user), ("c_derived", "virtual", 2, true));
    assert!(ix.class_of(1).is_none());
}

#[test]
fn list_filter_and_sort() {
    let ix = sample_index();
    let mut f = ListFilter::default();
    assert_eq!(ix.visible(&f).len(), 4);
    f.text = "DER".into();
    assert_eq!(ix.visible(&f), vec![1]);
    f = ListFilter { source: SourceChip::Found, ..Default::default() };
    assert_eq!(ix.visible(&f), vec![2]);
    f = ListFilter { source: SourceChip::User, ..Default::default() };
    assert_eq!(ix.visible(&f), vec![3]);
    f = ListFilter { has_ctor: true, ..Default::default() };
    assert_eq!(ix.visible(&f), vec![0, 1]);
    f = ListFilter { sort: ClassSort::Members, desc: true, ..Default::default() };
    assert_eq!(ix.visible(&f)[0], 1, "most members first");
}

#[test]
fn suggestions_prefer_prefixes_and_your_classes() {
    let ix = sample_index();
    let s: Vec<&str> = ix.suggest("c_", 10).iter().map(|c| c.name.as_str()).collect();
    assert_eq!(s[0], "c_mine", "yours first among prefix matches");
    assert!(s.contains(&"c_base") && !s.contains(&"cls_3188"));
    assert_eq!(ix.suggest("zzz", 5).len(), 0);
}

fn sample_detail() -> ClassDetail {
    ClassDetail::parse(&json!({
        "name":"c_derived","kind":"class","source":"rtti","confidence":"high","user":false,"rtti":true,"size":0,
        "bases":["c_base"],"derived":["c_more"],"vtables":[{"rva":"0x1100","va":"0x180001100"}],
        "methods":[
            {"fn":"0x30","va":"0x180000030","name":"c_derived::step","size":10,"role":"method","slot":-1,"vtable":"","source":"call","confidence":"med","by":"infer","user":false,"shadowed":false,"override":"","evidence":"called with this"},
            {"fn":"0x20","va":"0x180000020","name":"sub_20","size":30,"role":"virtual","slot":3,"vtable":"0x1100","source":"rtti","confidence":"high","by":"infer","user":false,"shadowed":false,"override":"new","evidence":""},
            {"fn":"0x10","va":"0x180000010","name":"sub_10","size":20,"role":"virtual","slot":1,"vtable":"0x1100","source":"rtti","confidence":"high","by":"infer","user":false,"shadowed":false,"override":"override","evidence":""},
            {"fn":"0x08","va":"0x180000008","name":"c_derived::c_derived","size":40,"role":"ctor","slot":-1,"vtable":"0x1100","source":"ctor-scan","confidence":"high","by":"infer","user":false,"shadowed":false,"override":"","evidence":"stores vtable"}
        ],
        "ctors":[
            {"fn":"0x90","name":"sub_90","role":"ctor","source":"ctor-scan","confidence":"low","user":false,"evidence":"inlined: vtable stored"},
            {"fn":"0x08","name":"c_derived::c_derived","role":"ctor","source":"ctor-scan","confidence":"high","user":false,"evidence":"stores vtable"},
            {"fn":"0x70","name":"mine","role":"ctor","source":"user","confidence":"high","user":true,"evidence":""}
        ],
        "dtors":[],
        "tree":{"ancestors":["c_base"],"root":{"name":"c_derived","derived":[{"name":"c_more","derived":[]}]}}
    }))
}

#[test]
fn methods_default_order_is_ctor_then_virtual_slots() {
    let d = sample_detail();
    let v = d.visible_methods("", None, MethodSort::Slot, false);
    let names: Vec<&str> = v.iter().map(|&i| d.methods[i].name.as_str()).collect();
    assert_eq!(names, vec!["c_derived::c_derived", "sub_10", "sub_20", "c_derived::step"]);
    let v = d.visible_methods("", None, MethodSort::Address, true);
    assert_eq!(d.methods[v[0]].rva, 0x30);
    assert_eq!(d.visible_methods("step", None, MethodSort::Slot, false).len(), 1);
    assert_eq!(d.visible_methods("", Some("virtual"), MethodSort::Slot, false).len(), 2);
    assert_eq!(d.visible_methods("0x20", None, MethodSort::Slot, false).len(), 1, "an address filters too");
}

#[test]
fn constructor_candidates_best_first() {
    let d = sample_detail();
    let c: Vec<u64> = d.ctor_candidates().iter().map(|m| m.rva).collect();
    assert_eq!(c, vec![0x70, 0x08, 0x90], "yours, then a real constructor, then an inlined site");
    assert!(d.dtor_candidates().is_empty());
    assert_eq!(d.tree.as_ref().unwrap().derived[0].name, "c_more");
    assert_eq!(d.ancestors, vec!["c_base"]);
}

fn names(r: u64) -> String {
    format!("sub_{r:X}")
}

#[test]
fn assign_plan_for_a_new_class_defines_it_first() {
    let ix = sample_index();
    let form = AssignForm { fns: vec![0x1A30, 0x1A40], class: " c_widget ".into(), bases: "c_base, c_other".into(), vtable: "0x180A4ECD8".into(), size: "0x58".into(), role: RoleChoice::Ctor, rename: true, ..Default::default() };
    let p = plan(&form, &ix, "mylib.dll", &names).unwrap();
    assert!(p.new_class);
    assert_eq!(p.define.unwrap(), ["class", "define", "mylib.dll", "c_widget", "--base", "c_base", "--base", "c_other", "--vtable", "0x180A4ECD8", "--size", "0x58", "--json"]);
    assert_eq!(p.assign, ["class", "assign", "mylib.dll", "0x1A30,0x1A40", "c_widget", "--role", "ctor", "--rename", "--json"]);
    assert!(p.preview.iter().any(|l| l.contains("2 functions become members of c_widget")));
}

#[test]
fn assign_plan_existing_class_virtual_slot_and_errors() {
    let ix = sample_index();
    let form = AssignForm { fns: vec![0x20], class: "c_base".into(), role: RoleChoice::Virtual, slot: "4".into(), ..Default::default() };
    let p = plan(&form, &ix, "m.dll", &names).unwrap();
    assert!(p.define.is_none() && !p.new_class);
    assert_eq!(p.assign, ["class", "assign", "m.dll", "0x20", "c_base", "--role", "virtual:4", "--json"]);
    let mut bad = form.clone();
    bad.slot = "x".into();
    assert!(plan(&bad, &ix, "m.dll", &names).unwrap_err().contains("slot"));
    bad = form.clone();
    bad.class = String::new();
    assert!(plan(&bad, &ix, "m.dll", &names).is_err());
    bad = form.clone();
    bad.fns.clear();
    assert!(plan(&bad, &ix, "m.dll", &names).is_err());
    bad = AssignForm { fns: vec![1, 2], class: "c_new".into(), vtable: "nope".into(), ..Default::default() };
    assert!(plan(&bad, &ix, "m.dll", &names).unwrap_err().contains("address"));
    bad = AssignForm { fns: vec![1, 2], class: "c_base".into(), rename: true, name: "go".into(), ..Default::default() };
    assert!(plan(&bad, &ix, "m.dll", &names).is_err(), "one name for two functions");
}

#[test]
fn undo_restores_the_users_earlier_records_and_forgets_the_new_one() {
    let mut op = ClassOp { label: "assign".into(), module: "m.dll".into(), class: "c_new".into(), ..Default::default() };
    op.learn(&json!({"assigned":[
        {"fn":"0x10","previous":[{"class":"c_old","role":"virtual","slot":2,"user":true,"shadowed":false}]},
        {"fn":"0x20","previous":[{"class":"c_guess","role":"method","slot":-1,"user":false,"shadowed":false}]}
    ],"renamed":[{"fn":"0x10","previous":"old_name","name":"c_new::m"}]}));
    let cmds = op.undo_commands();
    assert_eq!(cmds[0], ["class", "unassign", "m.dll", "0x10", "c_new", "--forget", "--json"]);
    assert_eq!(cmds[1], ["class", "assign", "m.dll", "0x10", "c_old", "--role", "virtual:2", "--json"]);
    assert_eq!(cmds[2], ["class", "unassign", "m.dll", "0x20", "c_new", "--forget", "--json"]);
    assert_eq!(cmds.len(), 3, "an automatic guess comes back by itself once your record is forgotten");
    assert_eq!(op.renamed, vec![(0x10, "old_name".to_string())]);
}

#[test]
fn unassign_undo_only_recreates() {
    let mut op = ClassOp { module: "m.dll".into(), unassign: true, ..Default::default() };
    op.learn(&json!({"unassigned":[{"fn":"0x5","previous":[{"class":"c_x","role":"ctor","slot":-1,"user":true,"shadowed":false}]}]}));
    let cmds = op.undo_commands();
    assert_eq!(cmds, vec![vec!["class", "assign", "m.dll", "0x5", "c_x", "--role", "ctor", "--json"]]);
}
