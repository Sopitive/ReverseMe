//! Number display formats in the views (model/numfmt.rs): the keys / menu set one through the CLI's `numfmt`, the
//! open C views are re-rendered from their original text, Ctrl+Z / Ctrl+Y undo and redo.
use super::core::{Core, FnState};
use super::slot::Slot;
use crate::model::disasm::Item;
use crate::model::numfmt::{self, Fmt};
use std::sync::Arc;

/// A number in a view: the instructions it may come from (one in the disassembly; a C line's instructions) and its value.
#[derive(Clone, Debug, PartialEq)]
pub struct NumTarget {
    pub rvas: Vec<u64>,
    pub value: u64,
    pub shown: String,
}

pub const NUM_KEY_C: &str = "hover_number_c";
pub const NUM_KEY_ASM: &str = "hover_number_asm";

#[derive(Clone, Debug)]
pub struct NumOp {
    pub rva: u64,
    pub value: u64,
    pub before: Option<Fmt>,
    pub after: Option<Fmt>,
}

/// Which instruction of a C line carries the value: the first whose operands spell it, else the first instruction.
fn owner(st: &FnState, t: &NumTarget) -> Option<u64> {
    let c = numfmt::canon(t.value);
    if let Some(d) = st.disasm.ready() {
        for it in &d.d.items {
            if let Item::Insn(x) = it {
                if t.rvas.contains(&x.rva) && x.ops.split(|ch: char| !ch.is_ascii_alphanumeric()).filter_map(numfmt::value_of).any(|v| numfmt::canon(v) == c) {
                    return Some(x.rva);
                }
            }
        }
    }
    t.rvas.first().copied()
}

impl Core {
    pub fn load_numfmts(&mut self) {
        let Some(name) = self.loaded().map(|l| l.md.name.clone()) else { return };
        let n2 = name.clone();
        self.jobs.spawn("Number formats", move |be, c| be.cli(&["numfmts", &n2, "--json"], c), move |core, r| {
            match r.map_err(|e| e.message).and_then(|out| numfmt::parse(&out)) {
                Ok(f) => { if let Some(l) = core.module(&name) { Arc::make_mut(&mut l.md).numfmt = f; } core.reapply_numfmts(); }
                Err(e) => core.log.push(format!("number formats not loaded: {e}")),
            }
        });
    }

    /// Re-render every open C view of the current module from its original text with the current formats.
    pub fn reapply_numfmts(&mut self) {
        let Some(l) = self.loaded() else { return };
        let fm = l.md.numfmt.clone();
        for st in l.fns.values_mut() {
            let Some(raw) = st.decomp_raw.clone() else { continue };
            let doc = numfmt::apply_doc(&raw, &fm).map(Arc::new).unwrap_or(raw);
            if st.decomp.ready().is_some() { st.decomp = Slot::Ready(doc); }
        }
    }

    /// A key / menu: show `t` as `f` (the same format again, or None, goes back to the default).
    pub fn set_number_format(&mut self, fn_rva: u64, t: NumTarget, f: Option<Fmt>) {
        let Some(l) = self.loaded() else { return };
        let Some(rva) = l.fns.get(&fn_rva).and_then(|st| owner(st, &t)) else { return };
        let before = l.md.numfmt.get(&(rva, numfmt::canon(t.value))).copied();
        let after = if f == before { None } else { f };
        self.write_numfmt(NumOp { rva, value: t.value, before, after }, true);
    }

    fn write_numfmt(&mut self, op: NumOp, record: bool) {
        let Some(l) = self.loaded() else { return };
        let module = l.md.name.clone();
        let key = (op.rva, numfmt::canon(op.value));
        {
            let md = Arc::make_mut(&mut l.md);
            match op.after { Some(f) => { md.numfmt.insert(key, f); } None => { md.numfmt.remove(&key); } }
        }
        if record {
            let mark = l.undo.len();
            super::extra::record_edit(l, super::extra::EditKind::NumFmt);
            l.extra.numfmt_undo.push((op.clone(), mark));
            l.extra.numfmt_redo.clear();
        }
        self.reapply_numfmts();
        let (a, v, fk) = (format!("0x{:X}", op.rva), format!("0x{:X}", op.value), op.after.map(|f| f.key()).unwrap_or("default").to_string());
        let before = op.before;
        self.jobs.spawn("Saving number format", move |be, c| be.cli(&["numfmt", &module, &a, &v, &fk], c), move |core, r| {
            if let Err(e) = r {
                if let Some(l) = core.loaded() {
                    let md = Arc::make_mut(&mut l.md);
                    match before { Some(f) => { md.numfmt.insert(key, f); } None => { md.numfmt.remove(&key); } }
                }
                core.reapply_numfmts();
                core.fail(e);
            }
        });
    }

    pub fn numfmt_undo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let Some((op, mark)) = l.extra.numfmt_undo.last().cloned() else { return false };
        if mark != l.undo.len() { return false; }
        l.extra.numfmt_undo.pop();
        l.extra.numfmt_redo.push((op.clone(), mark));
        self.write_numfmt(NumOp { before: op.after, after: op.before, ..op }, false);
        true
    }

    pub fn numfmt_redo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let Some((op, mark)) = l.extra.numfmt_redo.last().cloned() else { return false };
        if mark != l.undo.len() { return false; }
        l.extra.numfmt_redo.pop();
        l.extra.numfmt_undo.push((op.clone(), mark));
        self.write_numfmt(op, false);
        true
    }
}
