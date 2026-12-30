//! The two code views as selectable documents: the exact text that is painted, line by line.
use super::core::{DecompDoc, DisasmDoc};
use crate::model::asmrow::{self, Row};
use crate::model::disasm::Item;
use crate::model::lex::Kind;
use crate::model::textsel::SelDoc;
use crate::model::ModuleData;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

/// Lines folded away (strictly between a collapsed header and its closing brace).
pub fn hidden_lines(doc: &DecompDoc, collapsed: &HashSet<usize>) -> Vec<bool> {
    let mut hidden = vec![false; doc.lines.len()];
    let mut i = 0;
    while i < doc.lines.len() {
        if collapsed.contains(&i) {
            if let Some(end) = doc.folds[i] {
                for h in hidden.iter_mut().take(end).skip(i + 1) {
                    *h = true;
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    hidden
}

pub struct CodeSel<'a> {
    pub doc: &'a DecompDoc,
    pub show_hints: bool,
    pub hidden: Vec<bool>,
}

impl<'a> CodeSel<'a> {
    pub fn new(doc: &'a DecompDoc, show_hints: bool, collapsed: &HashSet<usize>) -> CodeSel<'a> {
        CodeSel { doc, show_hints, hidden: hidden_lines(doc, collapsed) }
    }
    /// Rows to draw: every line that is not folded away.
    pub fn rows(&self) -> Vec<usize> {
        (0..self.doc.lines.len()).filter(|&i| !self.hidden[i]).collect()
    }
}

impl SelDoc for CodeSel<'_> {
    fn line_count(&self) -> usize {
        self.doc.lines.len()
    }
    fn line(&self, i: usize) -> Cow<'_, str> {
        if self.show_hints || !self.doc.lines[i].toks.iter().any(|t| t.kind == Kind::Hint) {
            return Cow::Borrowed(&self.doc.plain[i]);
        }
        let l = &self.doc.lines[i];
        Cow::Owned(format!("{}{}", " ".repeat(l.indent), l.toks.iter().filter(|t| t.kind != Kind::Hint).map(|t| t.text.as_str()).collect::<String>()))
    }
    fn hidden(&self, i: usize) -> bool {
        self.hidden.get(i).copied().unwrap_or(false)
    }
}

pub fn incoming_counts(doc: &DisasmDoc) -> HashMap<usize, usize> {
    let mut m = HashMap::new();
    for it in &doc.d.items {
        if let Item::Insn(x) = it {
            if let Some(t) = x.local_to {
                *m.entry(t).or_insert(0) += 1;
            }
        }
    }
    m
}

/// `; name+0x10` for a direct branch / call target.
pub fn target_name(md: &ModuleData, target_va: Option<u64>) -> Option<String> {
    let rva = target_va?.wrapping_sub(md.image_base);
    md.containing(rva).map(|f| if f.rva == rva { f.name.clone() } else { format!("{}+0x{:X}", f.name, rva - f.rva) })
}

pub struct AsmSel<'a> {
    pub doc: &'a DisasmDoc,
    pub md: &'a ModuleData,
    pub bytes_on: bool,
    pub incoming: HashMap<usize, usize>,
}

impl<'a> AsmSel<'a> {
    pub fn new(doc: &'a DisasmDoc, md: &'a ModuleData, bytes_on: bool) -> AsmSel<'a> {
        AsmSel { doc, md, bytes_on, incoming: incoming_counts(doc) }
    }
    pub fn row(&self, i: usize) -> Row {
        let it = &self.doc.d.items[i];
        // number formats (H / _ / R / B) rewrite this instruction's operands
        let shown;
        let it = match it {
            Item::Insn(x) if !self.md.numfmt.is_empty() => match crate::model::numfmt::apply_ops(&x.ops, x.rva, &self.md.numfmt) {
                Some(ops) => { let mut y = x.clone(); y.ops = ops; shown = Item::Insn(y); &shown }
                None => it,
            },
            _ => it,
        };
        let name = match it {
            Item::Insn(x) => target_name(self.md, x.target_va),
            _ => None,
        };
        asmrow::row(it, self.bytes_on, name.as_deref(), self.incoming.get(&i).copied().unwrap_or(0), self.md.image_base)
    }
    /// RVAs of the instructions in the rows the selection touches.
    pub fn insn_rvas(&self, lines: impl Iterator<Item = usize>) -> Vec<u64> {
        lines.filter_map(|i| match self.doc.d.items.get(i) {
            Some(Item::Insn(x)) => Some(x.rva),
            _ => None,
        }).collect()
    }
}

impl SelDoc for AsmSel<'_> {
    fn line_count(&self) -> usize {
        self.doc.d.items.len()
    }
    fn line(&self, i: usize) -> Cow<'_, str> {
        Cow::Owned(self.row(i).text)
    }
}
