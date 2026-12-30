//! Writing library names: one background job per batch (`tag --name N --by sdk:<lib>`), one undo step per batch.
use super::class_ops::set_local_name;
use super::core::*;
use super::lib_state::*;
use super::libs::{conf_word, hex_of};
use super::slot::Slot;
use crate::rm::{Backend, Cancel, RmError};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Fresh,
    Redo,
}

pub fn write_all(be: &Backend, module: &str, b: &NameBatch, c: &Cancel) -> Result<Vec<usize>, RmError> {
    let by = format!("sdk:{}", b.lib);
    let mut ok = vec![];
    for (i, it) in b.items.iter().enumerate() {
        if c.is_cancelled() {
            break;
        }
        let ev: String = it.evidence.chars().take(300).collect();
        be.run("tag", &[module, &hex_of(it.rva), "--name", &it.new, "--by", &by, "--confidence", conf_word(it.conf), "--evidence", &ev, "--json"], false, c)?;
        ok.push(i);
    }
    Ok(ok)
}

pub fn unwrite_all(be: &Backend, module: &str, b: &NameBatch, c: &Cancel) -> Result<(), RmError> {
    for it in &b.items {
        be.run("untag", &[module, &hex_of(it.rva), "--all"], false, c)?;
    }
    Ok(())
}

/// A function goes back to its automatic name (the store no longer names it).
pub fn revert_local_name(l: &mut Loaded, rva: u64, old: &str) {
    let Some(i) = l.md.index_of(rva) else { return };
    let cur = l.md.funcs[i].name.clone();
    {
        let md = Arc::make_mut(&mut l.md);
        md.funcs[i].name = old.to_string();
        md.funcs[i].named = false;
    }
    Arc::make_mut(&mut l.names).remove(&cur);
    for st in l.fns.values_mut() {
        st.decomp = Slot::Empty;
    }
    l.list.dirty = true;
    l.extra.libs.dirty = true;
}

impl Core {
    pub fn apply_batch(&mut self, b: NameBatch, record: bool) {
        self.run_batch(b, if record { Kind::Fresh } else { Kind::Redo });
    }

    pub fn run_batch(&mut self, b: NameBatch, kind: Kind) {
        let Some(l) = self.loaded() else { return };
        let module = l.md.name.clone();
        l.extra.libs.saving = true;
        let label = b.label.clone();
        let (m2, b2) = (module.clone(), b.clone());
        self.jobs.spawn(
            format!("Saving {label} (sdk:{})", b.lib),
            move |be, c| write_all(be, &m2, &b2, c),
            move |core, r| core.batch_done(module, b, kind, r),
        );
    }

    pub fn batch_done(&mut self, module: String, mut b: NameBatch, kind: Kind, r: Result<Vec<usize>, RmError>) {
        let store = self.store_label();
        let Some(l) = self.loaded().filter(|l| l.md.name == module) else { return };
        l.extra.libs.saving = false;
        let done: Vec<usize> = r.as_ref().cloned().unwrap_or_default();
        let all = b.items.len();
        b.items = b.items.iter().enumerate().filter(|(i, _)| done.contains(i)).map(|(_, x)| x.clone()).collect();
        for it in &b.items {
            set_local_name(l, it.rva, &it.new);
        }
        if let Some(lp) = l.extra.libs.props.get_mut(&b.lib) {
            for it in &b.items {
                lp.decisions.remove(&it.rva);
            }
        }
        let n = b.items.len();
        if n > 0 {
            let marks = l.undo.len();
            l.extra.libs.undo.push(b.clone());
            l.extra.libs.undo_marks.push(marks);
            if kind == Kind::Fresh {
                super::extra::record_edit(l, super::extra::EditKind::Sdk);
                l.extra.libs.redo.clear();
                l.extra.libs.redo_marks.clear();
            }
            l.extra.libs.sel.clear();
        }
        l.extra.libs.refresh_proposed();
        l.extra.libs.last_note = format!("{} written to the {} as sdk:{}", b.label, store, b.lib);
        match r {
            Ok(_) if n == all => self.toast(format!("Saved {} (sdk:{}) to the {}. Ctrl+Z undoes the batch.", b.label, b.lib, store)),
            Ok(_) => self.toast(format!("Saved {n} of {all} names (cancelled)")),
            Err(e) => self.fail(e),
        }
    }

    pub fn sdk_undo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let ls = &mut l.extra.libs;
        let (Some(b), Some(mark)) = (ls.undo.last().cloned(), ls.undo_marks.last().copied()) else { return false };
        if mark != l.undo.len() {
            return false;
        }
        ls.undo.pop();
        ls.undo_marks.pop();
        ls.redo.push(b.clone());
        ls.redo_marks.push(mark);
        let module = l.md.name.clone();
        let (m2, b2) = (module.clone(), b.clone());
        self.jobs.spawn(
            format!("Undoing {} (sdk:{})", b.label, b.lib),
            move |be, c| unwrite_all(be, &m2, &b2, c),
            move |core, r| match r {
                Ok(()) => {
                    if let Some(l) = core.module(&module) {
                        for it in &b.items {
                            revert_local_name(l, it.rva, &it.old);
                        }
                        l.extra.libs.refresh_proposed();
                    }
                    core.toast(format!("Undid {} (sdk:{})", b.label, b.lib));
                }
                Err(e) => core.fail(e),
            },
        );
        true
    }

    pub fn sdk_redo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let ls = &mut l.extra.libs;
        let (Some(b), Some(mark)) = (ls.redo.last().cloned(), ls.redo_marks.last().copied()) else { return false };
        if mark != l.undo.len() {
            return false;
        }
        ls.redo.pop();
        ls.redo_marks.pop();
        self.run_batch(b, Kind::Redo);
        true
    }
}
