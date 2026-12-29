//! Self-test, type editor part: the struct / enum editor through the real UI against the real command line: create,
//! edit (rename + a field), undo / redo, an enum, Check, delete -- each verified in `types <m> user-header --json`.
//! Writes `<scratch>/type-editor.png`.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::Screen;
use crate::app::typeedit::TypeEditAct;
use crate::model::structedit::{DraftKind, FieldDraft};
use crate::settings::Settings;

type Check<'a> = &'a mut dyn FnMut(&str, bool, String);

fn idle(c: &mut crate::app::core::Core) -> bool {
    c.dialogs.type_edit.as_ref().map(|d| d.busy.is_empty()).unwrap_or(true)
        && !c.jobs.busy().iter().any(|j| j.label.starts_with("edit ") || j.label.starts_with("delete ") || j.label.starts_with("Undid") || j.label.starts_with("Redid") || j.label.starts_with("Reading type"))
}

pub fn run(check: Check, sample: &str, exe_hint: &str) {
    let base = super::scratch_base();
    let (proj, annot) = (base.join("proj-selftest-types"), base.join("annot-selftest-types"));
    for d in [&proj, &annot, &base.join("cfg-selftest-types")] { let _ = std::fs::remove_dir_all(d); let _ = std::fs::create_dir_all(d); }
    let mut s = Settings::default();
    s.project_dir = proj.to_string_lossy().into_owned();
    s.scratch_dir = annot.to_string_lossy().into_owned();
    s.reverseme_path = exe_hint.to_string();
    let mut h = Harness::new(base.join("cfg-selftest-types"), s, (1300, 860));
    h.core.open_path(sample.to_string());
    if !h.settle(300, |c| matches!(c.screen, Screen::Main(_))) { check("types: sample opens", false, "did not open".into()); return; }
    let name = h.core.loaded().unwrap().md.name.clone();
    let store = |h: &mut Harness| -> serde_json::Value {
        let be = h.core.jobs.be.clone().unwrap();
        be.cli(&["types", &name, "user-header", "--json"], &crate::rm::Cancel::new()).ok().and_then(|o| serde_json::from_str(&o).ok()).unwrap_or(serde_json::Value::Null)
    };
    let has = |v: &serde_json::Value, list: &str, n: &str| v[list].as_array().map(|a| a.iter().any(|r| r["name"] == n)).unwrap_or(false);
    let rec = |v: &serde_json::Value, n: &str| v["structs"].as_array().and_then(|a| a.iter().find(|r| r["name"] == n).cloned()).unwrap_or_default();

    // a new struct
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::New(DraftKind::Struct))]);
    if let Some(t) = h.core.dialogs.type_edit.as_mut().and_then(|d| d.draft.as_mut()) {
        t.name = "selftest_s".into();
        t.size = "0x10".into();
        t.fields = vec![FieldDraft { off: "0".into(), ty: "uint32_t".into(), name: "count".into(), ..Default::default() },
                        FieldDraft { off: "8".into(), ty: "selftest_s *".into(), name: "next".into(), ..Default::default() }];
    }
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::Check)]);
    let before_check = h.core.dialogs.type_edit.as_ref().map(|d| format!("busy={:?} err={:?}", d.busy, d.error)).unwrap_or_else(|| "no dialog".into());
    h.settle(60, |c| c.dialogs.type_edit.as_ref().map(|d| !d.report.is_empty() || !d.error.is_empty()).unwrap_or(true));
    let rep = h.core.dialogs.type_edit.as_ref().map(|d| format!("{}{}", d.report, d.error)).unwrap_or_default();
    let state = h.core.dialogs.type_edit.as_ref().map(|d| format!("busy={:?} report={:?} error={:?}", d.busy, d.report, d.error)).unwrap_or_else(|| "no dialog".into());
    let jobs: Vec<String> = h.core.jobs.busy().iter().map(|j| j.label.clone()).collect();
    check("types: Check lays it out and writes nothing", rep.contains("1 struct(s)") && !has(&store(&mut h), "structs", "selftest_s"), format!("before: {before_check}; after: {state}; jobs {jobs:?}"));
    for _ in 0..3 { h.frame(); }
    h.shot(&base, "type-editor");
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::Save)]);
    h.settle(60, idle);
    let v = store(&mut h);
    check("types: Save writes the new struct", has(&v, "structs", "selftest_s") && rec(&v, "selftest_s")["fields"].as_array().map(|a| a.len()) == Some(2), String::new());
    check("types: the editor closes after a save", h.core.dialogs.type_edit.is_none(), String::new());

    // edit it: rename + a field (the self-reference follows the rename)
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::Edit("selftest_s".into(), false))]);
    h.settle(60, |c| c.dialogs.type_edit.as_ref().map(|d| d.draft.is_some() || !d.error.is_empty()).unwrap_or(true));
    let loaded = h.core.dialogs.type_edit.as_ref().and_then(|d| d.draft.as_ref()).map(|t| t.fields.len()).unwrap_or(0);
    check("types: Edit loads the record from the store", loaded == 2, format!("{loaded} fields"));
    if let Some(t) = h.core.dialogs.type_edit.as_mut().and_then(|d| d.draft.as_mut()) {
        t.name = "selftest_s2".into();
        t.fields.push(FieldDraft { off: "4".into(), ty: "float".into(), name: "scale".into(), ..Default::default() });
    }
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::Save)]);
    h.settle(60, idle);
    let v = store(&mut h);
    let r2 = rec(&v, "selftest_s2");
    check("types: rename + new field saved, fields sorted by offset", !has(&v, "structs", "selftest_s") && r2["fields"][1]["name"] == "scale", r2.to_string().chars().take(200).collect());
    check("types: the self-pointer follows the rename", r2["fields"][2]["type"] == "selftest_s2 *", r2["fields"][2]["type"].to_string());
    // undo / redo
    h.do_actions(vec![Action::Undo]);
    h.settle(60, idle);
    let v = store(&mut h);
    check("types: Ctrl+Z restores the previous layout", has(&v, "structs", "selftest_s") && !has(&v, "structs", "selftest_s2"), String::new());
    h.do_actions(vec![Action::Redo]);
    h.settle(60, idle);
    check("types: Ctrl+Y applies it again", has(&store(&mut h), "structs", "selftest_s2"), String::new());
    // an enum
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::New(DraftKind::Enum))]);
    if let Some(t) = h.core.dialogs.type_edit.as_mut().and_then(|d| d.draft.as_mut()) {
        t.name = "selftest_e".into();
        t.values = vec![("SE_A".into(), "0".into()), ("SE_B".into(), "-1".into())];
    }
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::Save)]);
    h.settle(60, idle);
    let v = store(&mut h);
    let ev = v["enums"].as_array().and_then(|a| a.iter().find(|r| r["name"] == "selftest_e").cloned()).unwrap_or_default();
    let sb = ev["values"].as_array().and_then(|a| a.iter().find(|x| x["n"] == "SE_B").cloned()).unwrap_or_default();
    check("types: a new enum with a negative value (the store orders values by value)", sb["v"] == -1, ev.to_string());
    // delete the struct
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::Edit("selftest_s2".into(), false))]);
    h.settle(60, |c| c.dialogs.type_edit.as_ref().map(|d| d.draft.is_some()).unwrap_or(true));
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::Delete)]);
    h.settle(60, idle);
    let v = store(&mut h);
    check("types: Delete removes it and keeps the enum", !has(&v, "structs", "selftest_s2") && has(&v, "enums", "selftest_e"), String::new());
    // an invalid draft is refused before any CLI call
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::New(DraftKind::Struct))]);
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::Save)]);
    let err = h.core.dialogs.type_edit.as_ref().map(|d| d.error.clone()).unwrap_or_default();
    check("types: a draft with no name is refused", err.contains("needs a name"), err);
    h.do_actions(vec![Action::TypeEdit(TypeEditAct::Close)]);
}
