//! Address comments: `;` on an instruction or a C line (CLI `comment` / `comments`, model/comments.rs). The views
//! paint them; this keeps the dialog, writes through the CLI, and undoes / redoes them.
use super::core::{Core, FnState, Pane};
use crate::model::disasm::Item;
use std::sync::Arc;

/// The address-comment dialog: the address, the text being edited, and what was there before (for undo).
#[derive(Clone, Debug)]
pub struct AddrCommentDlg {
    pub rva: u64,
    pub text: String,
    pub before: String,
}

/// One comment change, for Ctrl+Z / Ctrl+Y.
#[derive(Clone, Debug)]
pub struct CommentOp {
    pub rva: u64,
    pub before: String,
    pub after: String,
}

/// The address at the caret of the focused pane: the instruction in the disassembly, or the first instruction of
/// the C line (its primary one when the line map names it). None: no caret, or a C line with no code.
pub fn caret_addr(st: &FnState) -> Option<u64> {
    match st.focus {
        Pane::Asm => {
            let d = st.disasm.ready()?;
            match d.d.items.get(st.asm_sel.caret_line()?)? { Item::Insn(x) => Some(x.rva), _ => None }
        }
        _ => {
            let d = st.decomp.ready()?;
            let l = d.linemap.as_ref()?.lines.get(st.code_sel.caret_line()?)?;
            l.primary.or_else(|| l.insns.first().copied())
        }
    }
}

impl Core {
    /// Load the module's comments in the background (silently nothing when the command line predates `comments`).
    pub fn load_comments(&mut self) {
        let Some(name) = self.loaded().map(|l| l.md.name.clone()) else { return };
        let n2 = name.clone();
        self.jobs.spawn("Comments", move |be, c| be.cli(&["comments", &n2, "--json"], c), move |core, r| {
            let Some(l) = core.module(&name) else { return };
            match r.map_err(|e| e.message).and_then(|out| crate::model::comments::parse(&out)) {
                Ok(c) => Arc::make_mut(&mut l.md).comments = c,
                Err(e) => core.log.push(format!("comments not loaded: {e}")),
            }
        });
    }

    pub fn begin_addr_comment(&mut self, rva: u64) {
        let before = self.loaded().and_then(|l| l.md.comments.get(&rva).map(|c| c.user.clone())).unwrap_or_default();
        self.dialogs.addr_comment = Some(AddrCommentDlg { rva, text: before.clone(), before });
    }

    /// Write a comment (an empty text deletes yours). `record`: push it on the undo stack (false for undo / redo).
    pub fn set_addr_comment(&mut self, rva: u64, text: String, record: bool) {
        let Some(l) = self.loaded() else { return };
        let module = l.md.name.clone();
        let before = l.md.comments.get(&rva).map(|c| c.user.clone()).unwrap_or_default();
        if before == text { return; }
        // show it at once; the CLI write follows (a failure puts the old text back)
        {
            let md = Arc::make_mut(&mut l.md);
            let e = md.comments.entry(rva).or_default();
            e.user = text.clone();
            if e.is_empty() { md.comments.remove(&rva); }
        }
        if record {
            let mark = l.undo.len();
            super::extra::record_edit(l, super::extra::EditKind::Comment);
            l.extra.comment_undo.push((CommentOp { rva, before: before.clone(), after: text.clone() }, mark));
            l.extra.comment_redo.clear();
        }
        let (m2, t2) = (module.clone(), text.clone());
        self.jobs.spawn("Saving comment", move |be, c| {
            let a = format!("0x{rva:X}");
            if t2.is_empty() { be.cli(&["comment", &m2, &a, "--delete"], c) } else { be.cli(&["comment", &m2, &a, &t2], c) }
        }, move |core, r| match r {
            Ok(_) => core.toast(if text.is_empty() { "Comment removed" } else { "Comment saved" }),
            Err(e) => {
                if let Some(l) = core.module(&module) {
                    let md = Arc::make_mut(&mut l.md);
                    let e2 = md.comments.entry(rva).or_default();
                    e2.user = before;
                    if e2.is_empty() { md.comments.remove(&rva); }
                }
                core.fail(e)
            }
        });
    }

    pub fn comment_undo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let Some((op, mark)) = l.extra.comment_undo.last().cloned() else { return false };
        if mark != l.undo.len() { return false; }
        l.extra.comment_undo.pop();
        l.extra.comment_redo.push((op.clone(), mark));
        self.set_addr_comment(op.rva, op.before, false);
        true
    }

    pub fn comment_redo(&mut self) -> bool {
        let Some(l) = self.loaded() else { return false };
        let Some((op, mark)) = l.extra.comment_redo.last().cloned() else { return false };
        if mark != l.undo.len() { return false; }
        l.extra.comment_redo.pop();
        l.extra.comment_undo.push((op.clone(), mark));
        self.set_addr_comment(op.rva, op.after, false);
        true
    }
}
