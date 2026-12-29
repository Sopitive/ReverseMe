//! Writing class associations: assign / unassign through the CLI, undo and redo, and the inference proposals.
use super::core::*;
use super::slot::Slot;
use crate::model::classes::*;
use crate::util::{hex, jnum};
use serde_json::Value;
use std::sync::Arc;

fn run_all(be: &crate::rm::Backend, cmds: &[Vec<String>], c: &crate::rm::Cancel) -> Result<Vec<Value>, crate::rm::RmError> {
    let mut out = vec![];
    for cmd in cmds {
        let a: Vec<&str> = cmd.iter().map(|s| s.as_str()).collect();
        out.push(be.cli_json(&a, c)?);
    }
    Ok(out)
}

impl Core {
    /// The assign dialog's Apply: define the class when it is new, then assign; remember the result so Ctrl+Z can take it back.
    pub fn do_assign(&mut self, form: AssignForm) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        let Slot::Ready(ix) = &l.extra.classes.index else {
            self.toast("The class list is still loading. Try again in a moment.");
            return;
        };
        let names = l.md.clone();
        let nf = move |r: u64| names.name_of(r);
        let plan = match crate::model::classes::plan(&form, ix, &module, &nf) {
            Ok(p) => p,
            Err(e) => {
                if let Some(d) = l.extra.classes.assign.as_mut() {
                    d.error = e;
                }
                return;
            }
        };
        l.extra.classes.assign = None;
        let mut op = ClassOp { label: format!("assign {} function(s) to {}", form.fns.len(), form.class.trim()), module, class: form.class.trim().to_string(), ..Default::default() };
        if let Some(d) = plan.define.clone() {
            op.forward.push(d);
        }
        op.forward.push(plan.assign.clone());
        self.run_class_op(op, true);
    }

    pub fn do_unassign(&mut self, fns: Vec<u64>, class: Option<String>) {
        let Screen::Main(l) = &mut self.screen else { return };
        if fns.is_empty() {
            return;
        }
        let module = l.md.name.clone();
        let list: Vec<String> = fns.iter().map(|f| hex(*f)).collect();
        let mut cmd: Vec<String> = vec!["class".into(), "unassign".into(), module.clone(), list.join(",")];
        if let Some(c) = &class {
            cmd.push(c.clone());
        }
        cmd.push("--json".into());
        let op = ClassOp { label: format!("unassign {} function(s)", fns.len()), forward: vec![cmd], module, class: class.unwrap_or_default(), unassign: true, ..Default::default() };
        self.run_class_op(op, true);
    }

    /// Run an operation's commands off-thread; on success it joins the undo stack and every class view reloads.
    pub fn run_class_op(&mut self, op: ClassOp, record: bool) {
        let label = op.label.clone();
        let cmds = op.forward.clone();
        let c = self.jobs.spawn(
            format!("Saving: {label}"),
            move |be, c| {
                let outs = run_all(be, &cmds, c)?;
                let mut op = op;
                if let Some(last) = outs.last() {
                    op.before.clear();
                    op.renamed.clear();
                    op.learn(last);
                }
                Ok((op, outs))
            },
            move |core, r| match r {
                Ok((op, outs)) => core.class_op_done(op, outs, record),
                Err(e) => core.fail(e),
            },
        );
        let _ = c;
    }

    fn class_op_done(&mut self, op: ClassOp, outs: Vec<Value>, record: bool) {
        let label = op.label.clone();
        let renamed: Vec<(u64, String)> = outs.last().map(|v| v["renamed"].as_array().cloned().unwrap_or_default().iter().filter_map(|r| Some((jnum(&r["fn"])?, r["name"].as_str()?.to_string()))).collect()).unwrap_or_default();
        let store = self.store_label();
        let module = op.module.clone();
        if let Some(l) = self.module(&module) {
            let marks = l.undo.len();
            if record {
                if !op.replay { super::extra::record_edit(l, super::extra::EditKind::Class); }
                l.extra.classes.undo.push(op);
                l.extra.classes.undo_marks.push(marks);
                l.extra.classes.redo.clear();
                l.extra.classes.redo_marks.clear();
            }
            l.extra.classes.multi.clear();
            for (rva, name) in &renamed {
                set_local_name(l, *rva, name);
            }
        }
        if self.loaded().is_some_and(|l| l.md.name == module) || module.is_empty() { self.reload_classes(); }
        self.toast(format!("Done: {label} (saved to the {store}). Ctrl+Z undoes it."));
    }

    pub fn class_undo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let cs = &mut l.extra.classes;
        let (Some(op), Some(mark)) = (cs.undo.last().cloned(), cs.undo_marks.last().copied()) else { return false };
        if mark != l.undo.len() {
            return false;
        }
        let cs = &mut l.extra.classes;
        cs.undo.pop();
        cs.undo_marks.pop();
        cs.redo.push(op.clone());
        cs.redo_marks.push(mark);
        let back = ClassOp { label: format!("undo: {}", op.label), forward: op.undo_commands(), module: op.module.clone(), ..Default::default() };
        let renames: Vec<(u64, String)> = op.renamed.clone();
        if !back.forward.is_empty() {
            self.run_class_op(back, false);
        } else {
            self.reload_classes();
        }
        for (rva, old) in renames {
            if !old.is_empty() && !old.starts_with("sub_") {
                self.rename(rva, old, false);
            }
        }
        true
    }

    pub fn class_redo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let cs = &mut l.extra.classes;
        let (Some(op), Some(mark)) = (cs.redo.last().cloned(), cs.redo_marks.last().copied()) else { return false };
        if mark != l.undo.len() {
            return false;
        }
        let cs = &mut l.extra.classes;
        cs.redo.pop();
        cs.redo_marks.pop();
        let again = ClassOp { forward: op.forward.clone(), before: vec![], renamed: vec![], replay: true, ..op };
        self.run_class_op(again, true);
        true
    }
}

/// A name changed behind the function list's back (class assign --rename): show it now.
pub fn set_local_name(l: &mut Loaded, rva: u64, name: &str) {
    let Some(i) = l.md.index_of(rva) else { return };
    let old = l.md.funcs[i].name.clone();
    {
        let md = Arc::make_mut(&mut l.md);
        md.funcs[i].name = name.to_string();
        md.funcs[i].named = true;
    }
    let names = Arc::make_mut(&mut l.names);
    names.remove(&old);
    names.insert(name.to_string(), rva);
    for st in l.fns.values_mut() {
        st.decomp = Slot::Empty;
    }
    l.list.dirty = true;
    l.extra.libs.dirty = true;
}
