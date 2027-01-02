//! Renames, comments and undo/redo (written through the CLI's annotation store).
use super::core::*;
use crate::model::detail;
use std::sync::Arc;

pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() < 256 && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '?' | '@' | '$' | ':' | '<' | '>' | ',' | '~' | '.'))
        && !n.chars().next().unwrap().is_ascii_digit()
}

impl Core {
    pub fn store_label(&self) -> &'static str {
        match self.settings.store_mode {
            crate::settings::StoreMode::Real => "project",
            crate::settings::StoreMode::Scratch => "scratch copy",
        }
    }

    /// The on-disk annotation store this GUI reads and writes: the command line's own, unless the settings say otherwise.
    pub fn store_path(&self) -> String {
        match (&self.jobs.be, self.settings.store_mode) {
            (Some(b), _) => b.env.store_dir().to_string_lossy().into_owned(),
            (None, crate::settings::StoreMode::Scratch) => self.settings.scratch_dir.clone(),
            (None, crate::settings::StoreMode::Real) => format!("{}/.reverseme/annotations", self.settings.project_dir.trim_end_matches('/')),
        }
    }

    /// How to run the command line so its writes land in the same store this GUI uses.
    pub fn store_sync_hint(&self) -> String {
        match &self.jobs.be {
            Some(b) if b.env.annot.is_some() && self.settings.store_mode == crate::settings::StoreMode::Real =>
                "The command line and agents use the same store: names they give show here by themselves.".into(),
            _ => format!("To share this store with the command line, set REVERSEME_ANNOT_DIR={}", self.store_path()),
        }
    }

    /// Rename now in the UI; confirm with the store in the background.
    pub fn rename(&mut self, rva: u64, new: String, record_undo: bool) {
        if !valid_name(&new) {
            self.fail(crate::rm::RmError::new("rename", format!("'{}' is not a usable name. Use letters, digits and _ only.", new)));
            return;
        }
        let label = self.store_label();
        // A data/global address isn't in md.funcs; name it in the store and refresh the current decompile.
        if self.loaded().is_some_and(|l| l.md.index_of(rva).is_none()) {
            self.rename_data(rva, new);
            return;
        }
        let Some(l) = self.loaded() else { return };
        let Some(i) = l.md.index_of(rva) else { return };
        let old = l.md.funcs[i].name.clone();
        let was_named = l.md.funcs[i].named;
        if old == new {
            return;
        }
        apply_name(l, i, &new, true);
        if record_undo {
            super::extra::record_edit(l, super::extra::EditKind::Rename);
            l.undo.push(RenameOp { rva, old: old.clone(), new: new.clone() });
            l.redo.clear();
        }
        let module = l.md.name.clone();
        let mm = module.clone();
        let (n2, old2) = (new.clone(), old.clone());
        self.jobs.spawn(
            format!("Saving name {}", new),
            move |be, c| detail::rename(be, &module, rva, &n2, c).map(|_| ()),
            move |core, r| match r {
                Ok(()) => core.toast(format!("Renamed to {} (saved to the {})", new, label)),
                Err(e) => {
                    if let Some(l) = core.module(&mm) {
                        if let Some(i) = l.md.index_of(rva) {
                            apply_name(l, i, &old2, was_named);
                        }
                    }
                    core.fail(e);
                }
            },
        );
    }

    /// Name a data/global address in the store, then reload the current function so the new name shows in
    /// its decompile. (No optimistic in-place edit: unlike a function, a global isn't a row in md.funcs.)
    pub fn rename_data(&mut self, rva: u64, new: String) {
        let label = self.store_label();
        let (module, cur) = match self.loaded() { Some(l) => (l.md.name.clone(), l.current), None => return };
        let mm = module.clone();
        let n2 = new.clone();
        self.jobs.spawn(
            format!("Saving name {}", new),
            move |be, c| detail::rename(be, &module, rva, &n2, c).map(|_| ()),
            move |core, r| match r {
                Ok(()) => {
                    core.toast(format!("Renamed data to {} (saved to the {})", new, label));
                    if let Some(cur) = cur { core.refresh_fn_in(&mm, cur); }   // re-decompile so the new name appears
                }
                Err(e) => core.fail(e),
            },
        );
    }

    /// Name a local/argument variable (the `localname` verb), then reload the current function so the new
    /// name appears in its decompile. `var` is the variable's current display name (auto vN/aN or a prior
    /// user name -- the verb resolves it to the stable auto-name key).
    pub fn rename_local(&mut self, fn_rva: u64, var: String, new: String) {
        if !valid_name(&new) {
            self.fail(crate::rm::RmError::new("rename", format!("'{}' is not a usable variable name. Use letters, digits and _ only.", new)));
            return;
        }
        let label = self.store_label();
        let (module, cur) = match self.loaded() { Some(l) => (l.md.name.clone(), l.current), None => return };
        let mm = module.clone();
        let fnhex = crate::util::hex(fn_rva);
        let (n2, v2) = (new.clone(), var.clone());
        self.jobs.spawn(
            format!("Naming {} -> {}", var, new),
            move |be, c| be.cli(&["localname", &module, &fnhex, &v2, &n2], c).map(|_| ()),
            move |core, r| match r {
                Ok(()) => {
                    core.toast(format!("Renamed variable to {} (saved to the {})", new, label));
                    if let Some(cur) = cur { core.refresh_fn_in(&mm, cur); }
                }
                Err(e) => core.fail(e),
            },
        );
    }

    /// Search: the tab's query through its CLI verb (model/search.rs), as a job the status bar can cancel.
    pub fn run_search(&mut self) {
        use crate::model::search::{self, Mode};
        let Some(l) = self.loaded() else { return };
        let (mode, text, module) = (l.extra.search.mode, l.extra.search.text.clone(), l.md.name.clone());
        let mm = module.clone();
        let a = match search::args(mode, &module, &text) {
            Ok(a) => a,
            Err(why) => { l.extra.search.hits.set(Err(crate::rm::RmError::new("search", why))); return; }
        };
        let cancel = self.jobs.spawn(
            format!("Searching {} for {}", mode.label().to_lowercase(), text.trim()),
            move |be, c| {
                let a2: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
                Ok(match mode {
                    Mode::Bytes => search::parse_bytes(&be.cli_json(&a2, c)?),
                    Mode::Strings => search::parse_strings(&be.cli_json(&a2, c)?),
                    Mode::Immediate => search::parse_imm(&be.cli(&a2, c)?),
                })
            },
            move |core, r| if let Some(l) = core.module(&mm) { l.extra.search.sel = 0; l.extra.search.hits.set(r); },
        );
        if let Some(l) = self.loaded() { l.extra.search.ran = mode; l.extra.search.hits.start(cancel); }
    }

    /// Xrefs to (IDA X): a local's uses come from the function's own text at once; an address's references are a job.
    pub fn show_xrefs(&mut self, q: crate::model::xrefs::XrefQuery) {
        use crate::model::xrefs::{self, XrefQuery};
        let Some(l) = self.loaded() else { return };
        let mut dlg = super::core::XrefsDlg { query: q.clone(), rows: Default::default(), filter: String::new(), sel: 0 };
        match &q {
            XrefQuery::Local(f, name) => {
                let rows = l.fns.get(f).and_then(|s| s.decomp.ready()).map(|d| xrefs::local_uses(&d.plain, name)).unwrap_or_default();
                dlg.rows.set(Ok(rows));
                self.dialogs.xrefs = Some(dlg);
            }
            XrefQuery::Addr(rva, name) => {
                let (module, rva, is_fn) = (l.md.name.clone(), *rva, l.md.find(*rva).is_some());
                let cancel = self.jobs.spawn(
                    format!("Xrefs to {}", name),
                    move |be, c| xrefs::load(be, &module, rva, is_fn, c),
                    move |core, r| if let Some(d) = core.dialogs.xrefs.as_mut() { if d.query == XrefQuery::Addr(rva, d.query.title()) { d.rows.set(r); } },
                );
                dlg.rows.start(cancel);
                self.dialogs.xrefs = Some(dlg);
            }
        }
    }

    /// Set type (Y): `types <m> set-*` with the new type, or `types <m> unset` for an empty one, then re-decompile.
    /// The user type it replaces is read first (`types applied --json`) so Ctrl+Z can put it back; `record` is false
    /// for that undo / redo itself.
    pub fn set_type(&mut self, t: crate::model::settype::TypeTarget, ty: String, record: bool) {
        let label = self.store_label();
        let (module, cur) = match self.loaded() { Some(l) => (l.md.name.clone(), l.current), None => return };
        let mm = module.clone();
        let ty = ty.trim().to_string();
        let (t2, ty2) = (t.clone(), ty.clone());
        self.jobs.spawn(
            format!("Set type of {}", t.name),
            move |be, c| crate::model::settype::apply(be, &module, &t2, &ty2, c),
            move |core, r| match r {
                Ok(before) => {
                    core.toast(if ty.is_empty() { format!("Cleared the type of {} (saved to the {})", t.name, label) } else { format!("{} is now {} (saved to the {})", t.name, ty, label) });
                    if record {
                        if let Some(l) = core.module(&mm) {
                            let mark = l.undo.len();
                            super::extra::record_edit(l, super::extra::EditKind::Type);
                            l.extra.type_redo.clear();
                            l.extra.type_undo.push((super::extra::TypeOp { target: t.clone(), before, after: (!ty.is_empty()).then(|| ty.clone()) }, mark));
                        }
                    }
                    if let Some(cur) = cur { core.refresh_fn_in(&mm, cur); }
                }
                Err(e) => core.fail(e),
            },
        );
    }

    fn type_undo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let Some((op, mark)) = l.extra.type_undo.last().cloned() else { return false };
        if mark != l.undo.len() { return false; }
        l.extra.type_undo.pop();
        l.extra.type_redo.push((op.clone(), mark));
        self.set_type(op.target, op.before.unwrap_or_default(), false);
        true
    }

    fn type_redo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let Some((op, mark)) = l.extra.type_redo.last().cloned() else { return false };
        if mark != l.undo.len() { return false; }
        l.extra.type_redo.pop();
        l.extra.type_undo.push((op.clone(), mark));
        self.set_type(op.target, op.after.unwrap_or_default(), false);
        true
    }

    pub fn undo(&mut self) {
        use super::extra::EditKind as K;
        // the most recent edit, whatever its kind
        if let Some(k) = self.loaded().and_then(|l| l.extra.edit_order.pop()) {
            let done = match k {
                K::Type => self.type_undo(), K::Comment => self.comment_undo(), K::NumFmt => self.numfmt_undo(),
                K::Class => self.class_undo(), K::Sdk => self.sdk_undo(), K::Rename => self.rename_undo(), K::Types => self.types_undo(),
            };
            if let Some(l) = self.loaded() { if done { l.extra.redo_order.push(k); } else { l.extra.edit_order.push(k); } }
            if done { return; }
        }
        if self.type_undo() || self.comment_undo() || self.numfmt_undo() || self.class_undo() || self.sdk_undo() {
            return;
        }
        self.rename_undo();
    }

    fn rename_undo(&mut self) -> bool {
        let Some(op) = self.loaded().and_then(|l| l.undo.pop()) else { return false };
        self.rename(op.rva, op.old.clone(), false);
        if let Some(l) = self.loaded() {
            l.redo.push(op);
        }
        true
    }

    pub fn redo(&mut self) {
        use super::extra::EditKind as K;
        if let Some(k) = self.loaded().and_then(|l| l.extra.redo_order.pop()) {
            let done = match k {
                K::Type => self.type_redo(), K::Comment => self.comment_redo(), K::NumFmt => self.numfmt_redo(),
                K::Class => self.class_redo(), K::Sdk => self.sdk_redo(), K::Rename => self.rename_redo(), K::Types => self.types_redo(),
            };
            if let Some(l) = self.loaded() { if done { l.extra.edit_order.push(k); } else { l.extra.redo_order.push(k); } }
            if done { return; }
        }
        if self.type_redo() || self.comment_redo() || self.numfmt_redo() || self.class_redo() || self.sdk_redo() {
            return;
        }
        self.rename_redo();
    }

    fn rename_redo(&mut self) -> bool {
        let Some(op) = self.loaded().and_then(|l| l.redo.pop()) else { return false };
        self.rename(op.rva, op.new.clone(), false);
        if let Some(l) = self.loaded() {
            l.undo.push(op);
        }
        true
    }

    pub fn set_comment(&mut self, rva: u64, text: String) {
        let Some(l) = self.loaded() else { return };
        let module = l.md.name.clone();
        let mm = module.clone();
        let t2 = text.clone();
        self.jobs.spawn(
            "Saving comment",
            move |be, c| detail::set_note(be, &module, rva, &t2, c),
            move |core, r| match r {
                Ok(()) => {
                    core.toast("Comment saved");
                    if let Some(st) = core.module(&mm).and_then(|l| l.fns.get_mut(&rva)) {
                        st.annot = super::slot::Slot::Empty;
                    }
                }
                Err(e) => core.fail(e),
            },
        );
    }
}

fn apply_name(l: &mut Loaded, i: usize, name: &str, named: bool) {
    let old = l.md.funcs[i].name.clone();
    let rva = l.md.funcs[i].rva;
    {
        let md = Arc::make_mut(&mut l.md);
        md.funcs[i].name = name.to_string();
        md.funcs[i].named = named;
    }
    let names = Arc::make_mut(&mut l.names);
    names.remove(&old);
    if named {
        names.insert(name.to_string(), rva);
    }
    // names appear inside other functions' text: re-lex lazily
    for st in l.fns.values_mut() {
        st.decomp = super::slot::Slot::Empty;
    }
    l.list.dirty = true;
    l.extra.libs.dirty = true;
}

#[cfg(test)]
mod tests {
    #[test]
    fn names() {
        assert!(super::valid_name("my_func"));
        assert!(!super::valid_name("1abc"));
        assert!(!super::valid_name("a b"));
        assert!(!super::valid_name(""));
    }
}
