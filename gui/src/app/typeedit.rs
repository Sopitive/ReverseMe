//! The struct / union / enum editor (Types tab): drafts in model/structedit.rs; this runs the jobs. A save reads the
//! user type store fresh (`types <m> user-header --json`), changes one record, and imports the document back
//! (`types <m> import <file.json>`, lossless); Check runs the same import with --dry-run. Undo imports the document
//! as it was before the save.
use super::core::Core;
use crate::model::structedit::{self, DraftKind, TypeDraft};
use crate::rm::{Backend, Cancel, RmError};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub enum TypeEditAct {
    /// Edit a store record by name (enum: true for the enums list).
    Edit(String, bool),
    /// A new user type of a kind.
    New(DraftKind),
    /// A draft made by the view (an inferred type to become a user type).
    Draft(TypeDraft),
    Check,
    Save,
    Delete,
    Close,
}

pub struct TypeEditDlg {
    pub draft: Option<TypeDraft>,
    /// Loading the record / running a check or save.
    pub busy: String,
    pub report: String,
    pub error: String,
    /// Asked once before Delete.
    pub confirm_delete: bool,
}

/// One saved edit: the store document before and after (strings, imported back on undo / redo).
#[derive(Clone, Debug)]
pub struct TypesOp {
    pub label: String,
    pub before: Arc<String>,
    pub after: Arc<String>,
}

fn scratch_file(module: &str) -> std::path::PathBuf {
    let d = dirs::cache_dir().unwrap_or_else(std::env::temp_dir).join("reverseme-gui").join("typeedit");
    let _ = std::fs::create_dir_all(&d);
    d.join(format!("{}-{}.json", module.replace(|c: char| !c.is_ascii_alphanumeric() && c != '.', "_"), std::process::id()))
}

fn read_store(be: &Backend, m: &str, c: &Cancel) -> Result<String, RmError> {
    be.cli(&["types", m, "user-header", "--json"], c)
}

fn import(be: &Backend, m: &str, text: &str, dry: bool, c: &Cancel) -> Result<String, RmError> {
    let f = scratch_file(m);
    std::fs::write(&f, text).map_err(|e| RmError::new("types import", format!("cannot write {}: {e}", f.display())))?;
    let fs = f.to_string_lossy().into_owned();
    let mut args = vec!["types", m, "import", fs.as_str()];
    if dry { args.push("--dry-run"); }
    let r = be.cli(&args, c);
    let _ = std::fs::remove_file(&f);
    r
}

fn parse_doc(s: &str) -> serde_json::Value {
    serde_json::from_str::<serde_json::Value>(s.trim()).ok().filter(|v| v.get("format").is_some()).unwrap_or_else(structedit::empty_doc)
}

/// The report lines worth showing: the counts line and the notes / asserts.
fn summary(out: &str) -> String {
    out.lines().filter(|l| l.starts_with("// types") || l.starts_with("note:") || l.starts_with("ASSERT")).take(12).collect::<Vec<_>>().join("\n")
}

impl Core {
    pub fn type_edit(&mut self, act: TypeEditAct) {
        let Some(module) = self.loaded().map(|l| l.md.name.clone()) else { return };
        match act {
            TypeEditAct::Close => self.dialogs.type_edit = None,
            TypeEditAct::New(k) => self.dialogs.type_edit = Some(TypeEditDlg { draft: Some(TypeDraft::new(k)), busy: String::new(), report: String::new(), error: String::new(), confirm_delete: false }),
            TypeEditAct::Draft(d) => self.dialogs.type_edit = Some(TypeEditDlg { draft: Some(d), busy: String::new(), report: String::new(), error: String::new(), confirm_delete: false }),
            TypeEditAct::Edit(name, is_enum) => {
                self.dialogs.type_edit = Some(TypeEditDlg { draft: None, busy: format!("Reading {name}..."), report: String::new(), error: String::new(), confirm_delete: false });
                let n2 = name.clone();
                self.jobs.spawn(format!("Reading type {name}"), move |be, c| read_store(be, &module, c), move |core, r| {
                    let Some(d) = core.dialogs.type_edit.as_mut() else { return };
                    d.busy.clear();
                    match r {
                        Ok(s) => {
                            let doc = parse_doc(&s);
                            let list = if is_enum { "enums" } else { "structs" };
                            match doc[list].as_array().and_then(|a| a.iter().find(|x| x["name"].as_str() == Some(n2.as_str()))) {
                                Some(rec) => d.draft = Some(TypeDraft::from_record(rec, is_enum)),
                                None => d.error = format!("{n2} is not in the user type store"),
                            }
                        }
                        Err(e) => d.error = e.message,
                    }
                });
            }
            TypeEditAct::Check | TypeEditAct::Save | TypeEditAct::Delete => self.type_write(module, act),
        }
    }

    fn type_write(&mut self, module: String, act: TypeEditAct) {
        let Some(d) = self.dialogs.type_edit.as_mut() else { return };
        let Some(draft) = d.draft.clone() else { return };
        let delete = matches!(act, TypeEditAct::Delete);
        let dry = matches!(act, TypeEditAct::Check);
        if !delete {
            let errs = draft.errors();
            if !errs.is_empty() { d.error = errs.join("\n"); return; }
        }
        if delete && draft.original.is_none() { self.dialogs.type_edit = None; return; }
        d.error.clear();
        d.busy = (if dry { "Checking..." } else if delete { "Deleting..." } else { "Saving..." }).into();
        let label = format!("{} {} {}", if delete { "delete" } else { "edit" }, draft.kind.label(), draft.name.trim());
        let m2 = module.clone();
        self.jobs.spawn(label.clone(), move |be, c| {
            let before = read_store(be, &m2, c)?;
            let mut doc = parse_doc(&before);
            let note = if delete {
                let uses = structedit::delete(&mut doc, draft.original.as_deref().unwrap_or(""), draft.kind == DraftKind::Enum);
                if uses > 0 { format!("{uses} field(s) still name it (they print as a forward declaration)") } else { String::new() }
            } else {
                let n = structedit::apply(&mut doc, &draft).map_err(|e| RmError::new("type edit", e))?;
                if n > 0 { format!("renamed {n} use(s) in other types") } else { String::new() }
            };
            if doc["source"].as_str().map(|x| x.is_empty()).unwrap_or(true) { doc["source"] = serde_json::json!("GUI type editor"); }
            let after = serde_json::to_string_pretty(&doc).unwrap_or_default();
            let out = import(be, &m2, &after, dry, c)?;
            Ok((summary(&out), note, before, after))
        }, move |core, r| {
            match r {
                Ok((sum, note, before, after)) => {
                    let report = if note.is_empty() { sum } else { format!("{sum}\n{note}") };
                    if dry {
                        if let Some(d) = core.dialogs.type_edit.as_mut() { d.busy.clear(); d.report = report; }
                        return;
                    }
                    if let Some(l) = core.module(&module) {
                        super::extra::record_edit(l, super::extra::EditKind::Types);
                        l.extra.types_undo.push(TypesOp { label: label.clone(), before: Arc::new(before), after: Arc::new(after) });
                        l.extra.types_redo.clear();
                    }
                    core.dialogs.type_edit = None;
                    core.log.push(format!("{label}: {}", report.replace('\n', "; ")));
                    core.toast(format!("Saved: {label} (Ctrl+Z undoes it)"));
                    core.after_types_changed(&module);
                }
                Err(e) => if let Some(d) = core.dialogs.type_edit.as_mut() { d.busy.clear(); d.error = format!("{}\n{}", e.message, e.detail.lines().filter(|l| !l.trim().is_empty()).take(8).collect::<Vec<_>>().join("\n")); } else { core.fail(e) },
            }
        });
    }

    /// The user types changed: reload the Types tab and decompile the open functions again (they print the types).
    pub fn after_types_changed(&mut self, module: &str) {
        if let Some(l) = self.module(module) {
            for st in l.fns.values_mut() { st.decomp = super::slot::Slot::Empty; st.decomp_raw = None; }
        }
        self.load_table(super::tabs::TableId::Types, true);
        self.ensure_visible();
    }

    fn types_import_text(&mut self, text: Arc<String>, label: String) {
        let Some(module) = self.loaded().map(|l| l.md.name.clone()) else { return };
        let m2 = module.clone();
        self.jobs.spawn(label.clone(), move |be, c| import(be, &m2, &text, false, c), move |core, r| match r {
            Ok(_) => { core.toast(label); core.after_types_changed(&module); }
            Err(e) => core.fail(e),
        });
    }

    pub fn types_undo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let Some(op) = l.extra.types_undo.pop() else { return false };
        l.extra.types_redo.push(op.clone());
        self.types_import_text(op.before, format!("Undid: {}", op.label));
        true
    }

    pub fn types_redo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let Some(op) = l.extra.types_redo.pop() else { return false };
        l.extra.types_undo.push(op.clone());
        self.types_import_text(op.after, format!("Redid: {}", op.label));
        true
    }
}
