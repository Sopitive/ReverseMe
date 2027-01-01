//! Running a copy: gathers the selection, formats it, puts it on the clipboard and says so.
use super::copy::{AddrKind, CopyKind, TokenCopy};
use super::core::{Core, FnState, Pane, Screen};
use super::seldocs::{AsmSel, CodeSel};
use crate::model::copy_asm::{self, AddrFmt};
use crate::model::copy_bytes;
use crate::model::copy_code;
use crate::model::insnjson::InsnTable;
use crate::model::textsel::SelDoc;
use crate::util::hex;
use std::sync::Arc;

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", n, if n == 1 { one } else { many })
}

impl Core {
    /// Put text on the clipboard (applied at the end of the frame) and show a toast.
    pub fn put(&mut self, text: String, what: impl Into<String>) {
        self.clipboard = Some(text);
        self.toast(format!("Copied {}", what.into()));
    }

    /// Ctrl+C: the user's default for the pane.
    pub fn copy_default(&mut self, pane: Pane) {
        let key = if pane == Pane::Asm { self.settings.copy_default_asm.clone() } else { self.settings.copy_default_code.clone() };
        let kind = CopyKind::from_key(&key).unwrap_or(CopyKind::Text);
        self.copy_special_inner(kind, pane, false);
    }

    pub fn copy_special(&mut self, kind: CopyKind, pane: Pane) {
        self.copy_special_inner(kind, pane, true);
    }

    pub fn repeat_special(&mut self, pane: Pane) {
        match self.last_special {
            Some(k) => self.copy_special_inner(k, pane, false),
            None => self.toast("Nothing to repeat yet: pick an entry from Edit > Copy special first"),
        }
    }

    fn copy_special_inner(&mut self, kind: CopyKind, pane: Pane, remember: bool) {
        if remember && kind != CopyKind::Text {
            self.last_special = Some(kind);
        }
        let Screen::Main(l) = &mut self.screen else { return };
        let Some(rva) = l.current else { return };
        let md = l.md.clone();
        let Some(st) = l.fns.get_mut(&rva) else { return };
        if kind.needs_insns() && pane == Pane::Asm && !missing_tables(st, &md).is_empty() { st.insns = super::slot::Slot::Empty; }
        if kind.needs_insns() && st.insns.ready().is_none() {
            if st.insns.is_empty() {
                self.load_insns(rva);
            }
            if let Some(st) = self.loaded().and_then(|l| l.fns.get_mut(&rva)) {
                st.pending_copy = Some((kind, pane));
            }
            self.toast("Reading the instruction bytes...");
            return;
        }
        let res = match pane {
            Pane::Asm => asm_copy(kind, st, &md),
            Pane::Code => code_copy(kind, st, &md, rva),
        };
        match res {
            Ok(Done::Text(t, what)) => self.put(t, what),
            Ok(Done::FileOffsets(first, rvas, fmt)) => self.copy_file_offsets(first, rvas, fmt),
            Err(e) => self.toast(e),
        }
    }

    /// What a copy would put on the clipboard (for the chooser's preview). Starts the instruction table when it is needed.
    pub fn preview(&mut self, kind: CopyKind, pane: Pane) -> String {
        let Screen::Main(l) = &mut self.screen else { return String::new() };
        let Some(rva) = l.current else { return String::new() };
        let md = l.md.clone();
        let Some(st) = l.fns.get_mut(&rva) else { return String::new() };
        if kind.needs_insns() && pane == Pane::Asm && !missing_tables(st, &md).is_empty() { st.insns = super::slot::Slot::Empty; }
        if kind.needs_insns() && st.insns.ready().is_none() {
            let start = st.insns.is_empty();
            if start {
                self.load_insns(rva);
            }
            return "Reading the instruction bytes...".into();
        }
        let r = match pane {
            Pane::Asm => asm_copy(kind, st, &md),
            Pane::Code => code_copy(kind, st, &md, rva),
        };
        match r {
            Ok(Done::Text(t, _)) => t,
            Ok(Done::FileOffsets(_, v, _)) => format!("({} file offset(s): looked up when you copy)", v.len()),
            Err(e) => e,
        }
    }

    /// Start (or restart) reading the instruction table of a function.
    pub fn load_insns(&mut self, rva: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        let md = l.md.clone();
        let Some(st) = l.fns.get_mut(&rva) else { return };
        if st.insns.is_loading() {
            return;
        }
        let more: Vec<u64> = touched(st, &md).into_iter().filter(|r| *r != rva).collect();
        let m2 = module.clone();
        let c = self.jobs.spawn("Reading instruction bytes", move |be, c| {
            let mut t = crate::model::loaders::insns(be, &m2, rva, c)?;
            for r in more {
                let o = crate::model::loaders::insns(be, &m2, r, c)?;
                let all = Arc::make_mut(&mut t);
                all.join((*o).clone());
                all.fns.push(r);
            }
            Ok(t)
        }, move |core, r| {
            let is_active = core.loaded().is_some_and(|l| l.md.name == module);
            let pend = {
                let Some(l) = core.module(&module) else { return };
                let Some(st) = l.fns.get_mut(&rva) else { return };
                st.insns.set(r);
                st.pending_copy.take()
            };
            if let Some((k, p)) = pend.filter(|_| is_active) {
                if core.loaded().and_then(|l| l.fns.get(&rva)).map(|s| s.insns.ready().is_some()).unwrap_or(false) {
                    core.copy_special_inner(k, p, false);
                } else {
                    core.toast("Could not read the instruction bytes (see the status bar)");
                }
            }
        });
        if let Some(st) = self.loaded().and_then(|l| l.fns.get_mut(&rva)) {
            st.insns.start(c);
        }
    }

    fn copy_file_offsets(&mut self, first: u64, rvas: Vec<u64>, fmt: AddrKind) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        let _ = fmt;
        let c = self.jobs.spawn("Looking up file offsets", move |be, c| {
            let t = be.cli(&["readstatic", &module, &hex(first), "1"], c)?;
            let off = t.split("file off 0x").nth(1).and_then(|s| s.split(|c: char| !c.is_ascii_hexdigit()).next()).and_then(|h| u64::from_str_radix(h, 16).ok());
            off.ok_or_else(|| crate::rm::RmError::new("readstatic", "the address is not backed by file bytes (uninitialised data?)"))
        }, move |core, r| match r {
            Ok(base_off) => {
                let text = rvas.iter().map(|x| format!("0x{:X}", base_off + (x - first))).collect::<Vec<_>>().join("\n");
                core.put(text, plural(rvas.len(), "file offset", "file offsets"));
            }
            Err(e) => core.fail(e),
        });
        let _ = c;
    }

    /// Copy special on one token / address under the pointer.
    pub fn copy_token(&mut self, what: TokenCopy, text: String, target: Option<u64>) {
        let Screen::Main(l) = &mut self.screen else { return };
        let (module, base) = (l.md.name.clone(), l.md.image_base);
        match what {
            TokenCopy::Rva => self.put(hex(target.unwrap_or(0)), "RVA"),
            TokenCopy::Va => self.put(hex(base + target.unwrap_or(0)), "VA"),
            TokenCopy::ModRva => self.put(copy_asm::module_rva(&module, target.unwrap_or(0)), "module+rva"),
            TokenCopy::Name => self.put(text, "name"),
            TokenCopy::Compact => {
                let t = copy_code::compact_name(&text);
                self.put(t, "compact name");
            }
            TokenCopy::StringValue => match copy_code::string_value(&text) {
                Some(v) => {
                    let n = v.chars().count();
                    self.put(v, format!("string value ({} chars)", n));
                }
                None => self.toast("That is not a string literal"),
            },
            TokenCopy::FileOffset => self.copy_file_offsets(target.unwrap_or(0), vec![target.unwrap_or(0)], AddrKind::File),
        }
    }
}

pub enum Done {
    Text(String, String),
    /// First RVA and every RVA to translate to file offsets.
    FileOffsets(u64, Vec<u64>, AddrKind),
}

/// Functions with selected instructions whose bytes the loaded table does not have (the selection can reach into neighbours).
fn missing_tables(st: &FnState, md: &crate::model::ModuleData) -> Vec<u64> {
    let (Some(doc), Some(t)) = (st.disasm.ready(), st.insns.ready()) else { return vec![] };
    let mut v: Vec<u64> = insn_rvas(st, &AsmSel::new(doc, md, false)).into_iter().filter_map(|r| md.containing(r)).map(|f| f.rva).filter(|r| !t.fns.contains(r)).collect();
    v.dedup();
    v
}

/// The functions the selected instructions are in.
fn touched(st: &FnState, md: &crate::model::ModuleData) -> Vec<u64> {
    let Some(doc) = st.disasm.ready() else { return vec![] };
    let mut v: Vec<u64> = insn_rvas(st, &AsmSel::new(doc, md, false)).into_iter().filter_map(|r| md.containing(r)).map(|f| f.rva).collect();
    v.dedup();
    v
}

fn insn_rvas(st: &FnState, d: &AsmSel) -> Vec<u64> {
    if st.asm_sel.active {
        d.insn_rvas(st.asm_sel.lines())
    } else {
        d.insn_rvas(d.doc.d.own.clone())
    }
}

fn asm_copy(kind: CopyKind, st: &mut FnState, md: &crate::model::ModuleData) -> Result<Done, String> {
    let Some(doc) = st.disasm.ready().cloned() else { return Err("The disassembly is not loaded yet".into()) };
    let bytes_on = st.bytes_on;
    let d = AsmSel::new(&doc, md, bytes_on);
    if kind == CopyKind::Text || kind == CopyKind::TextWithFolded {
        let t = st.asm_sel.text_or_line(&d, true);
        if t.is_empty() {
            return Err("Nothing selected: click or drag in the disassembly first".into());
        }
        let n = t.lines().count();
        return Ok(Done::Text(t, plural(n, "line", "lines")));
    }
    let rvas = insn_rvas(st, &d);
    if rvas.is_empty() {
        return Err("Select some instructions first".into());
    }
    let table: Arc<InsnTable> = st.insns.ready().cloned().ok_or("The instruction bytes are not loaded")?;
    let sel = table.select(&rvas);
    if sel.is_empty() {
        return Err("Those instructions are not in the table".into());
    }
    let n = sel.len();
    let nb = copy_asm::byte_count(&sel);
    let what_insns = format!("{} ({} bytes)", plural(n, "instruction", "instructions"), nb);
    Ok(match kind {
        CopyKind::Bytes(f) => Done::Text(copy_bytes::fmt_bytes(&copy_asm::all_bytes(&sel), f), plural(nb, "byte", "bytes")),
        CopyKind::Addresses(AddrKind::File) => Done::FileOffsets(sel[0].rva, sel.iter().map(|i| i.rva).collect(), AddrKind::File),
        CopyKind::Addresses(a) => {
            let t = match a {
                AddrKind::Rva => copy_asm::addresses(&sel, AddrFmt::Rva),
                AddrKind::Va => copy_asm::addresses(&sel, AddrFmt::Va),
                _ => sel.iter().map(|i| copy_asm::module_rva(&table.module, i.rva)).collect::<Vec<_>>().join("\n"),
            };
            Done::Text(t, plural(n, "address", "addresses"))
        }
        CopyKind::InsnsOnly => Done::Text(copy_asm::instructions_only(&sel), what_insns),
        CopyKind::Listing => Done::Text(copy_asm::listing(&sel), what_insns),
        CopyKind::Assembler => {
            let base = md.image_base;
            Done::Text(copy_asm::assembler(&sel, &table, &|va| md.containing(va.wrapping_sub(base)).filter(|f| f.rva == va.wrapping_sub(base)).map(|f| f.name.clone())), what_insns)
        }
        CopyKind::Pattern(f, m) => {
            let p = copy_bytes::pattern_of(&sel, m);
            Done::Text(copy_bytes::fmt_pattern(&p, f), format!("pattern ({} bytes, {} fixed)", p.len(), copy_bytes::fixed_bytes(&p)))
        }
        CopyKind::Yara(m) => {
            let p = copy_bytes::pattern_of(&sel, m);
            let name = md.name_of(table.fn_rva);
            let range = format!("0x{:X}..0x{:X}", sel[0].rva, sel[n - 1].rva + sel[n - 1].len() as u64);
            Done::Text(copy_bytes::yara_rule(&name, &table.module, &range, &p), format!("YARA rule ({} bytes)", p.len()))
        }
        _ => return Err("That copy does not apply to the disassembly".into()),
    })
}

fn code_copy(kind: CopyKind, st: &mut FnState, md: &crate::model::ModuleData, fn_rva: u64) -> Result<Done, String> {
    let Some(doc) = st.decomp.ready().cloned() else { return Err("The decompiled code is not loaded yet".into()) };
    let d = CodeSel::new(&doc, st.show_hints, &st.collapsed);
    let all: Vec<usize> = (0..d.line_count()).collect();
    let chosen: Vec<usize> = if st.code_sel.active { if kind == CopyKind::TextWithFolded { st.code_sel.lines().collect() } else { st.code_sel.visible_lines(&d) } } else { all.clone() };
    let texts: Vec<String> = chosen.iter().map(|&i| d.line(i).into_owned()).collect();
    let refs: Vec<&str> = texts.iter().map(|s| s.as_str()).collect();
    let all_texts: Vec<String> = all.iter().map(|&i| d.line(i).into_owned()).collect();
    let all_refs: Vec<&str> = all_texts.iter().map(|s| s.as_str()).collect();
    let nl = |n: usize| plural(n, "line", "lines");
    Ok(match kind {
        CopyKind::Text | CopyKind::TextWithFolded => {
            let t = st.code_sel.text_or_line(&d, kind == CopyKind::TextWithFolded);
            if t.is_empty() {
                return Err("Nothing selected: click or drag in the code first".into());
            }
            let n = t.lines().count();
            Done::Text(t, nl(n))
        }
        CopyKind::PlainC => Done::Text(copy_code::plain_c(&refs), nl(refs.len())),
        CopyKind::WithLineNumbers => {
            let pairs: Vec<(usize, &str)> = chosen.iter().copied().zip(refs.iter().copied()).collect();
            Done::Text(copy_code::with_numbers(&pairs), nl(pairs.len()))
        }
        CopyKind::Signature => Done::Text(copy_code::signature(&all_refs), "function signature".into()),
        CopyKind::FnName => {
            let sig = copy_code::signature(&all_refs);
            Done::Text(copy_code::function_name(&sig).unwrap_or_else(|| md.name_of(fn_rva)), "function name".into())
        }
        CopyKind::FnAddr(AddrKind::Rva) => Done::Text(hex(fn_rva), "function RVA".into()),
        CopyKind::FnAddr(AddrKind::Va) => Done::Text(hex(md.image_base + fn_rva), "function VA".into()),
        CopyKind::FnAddr(AddrKind::File) => Done::FileOffsets(fn_rva, vec![fn_rva], AddrKind::File),
        CopyKind::FnAddr(AddrKind::ModRva) => Done::Text(copy_asm::module_rva(&md.name, fn_rva), "module+rva".into()),
        CopyKind::WholeFunction => Done::Text(all_refs.join("\n"), nl(all_refs.len())),
        CopyKind::Markdown => Done::Text(copy_code::markdown(&refs.join("\n"), "c"), format!("{} as Markdown", nl(refs.len()))),
        CopyKind::InsnsBehind => {
            let lm = doc.linemap.as_ref().ok_or("This function has no line map (the command line is too old?)")?;
            let rvas: Vec<u64> = lm.insns_of_lines(&chosen).iter().map(|x| x.0).collect();
            let table = st.insns.ready().cloned().ok_or("The instruction bytes are not loaded")?;
            let sel = table.select(&rvas);
            if sel.is_empty() {
                return Err("No instructions map to the selected lines".into());
            }
            Done::Text(copy_asm::listing(&sel), plural(sel.len(), "instruction", "instructions"))
        }
        _ => return Err("That copy does not apply to the C code".into()),
    })
}
