//! Navigation and the lazy loading that follows it.
use super::core::*;
use super::slot::Slot;
use super::tabs::TabKind;
use super::extra::DataView;
use crate::model::lex::{self, Symbols};
use crate::model::{detail, disasm, graph, loaders};
use std::sync::Arc;

impl Core {
    /// Show a function (its start address) in its own tab and record it in the history.
    pub fn goto(&mut self, rva: u64) {
        self.goto_inner(rva, true);
    }

    pub fn goto_inner(&mut self, rva: u64, record: bool) {
        let Screen::Main(l) = &mut self.screen else { return };
        let start = l.md.containing(rva).map(|f| f.rva);
        let Some(fr) = start else {
            self.goto_data(rva, record);
            return;
        };
        if record {
            l.history.push(fr);
        }
        // a function seen for the first time opens in the view that is being used
        let mode = match l.tabs.get(l.active) { Some(TabKind::Function(r)) if l.beside.is_none() => l.fns.get(r).map(|s| s.mode), _ => None };
        l.current = Some(fr);
        let opts = l.last_opts.clone();
        l.fns.entry(fr).or_insert_with(|| { let mut s = FnState::new(); s.opts = opts; if let Some(m) = mode { s.mode = m; } s });
        let tab = TabKind::Function(fr);
        let at = match l.tabs.iter().position(|t| *t == tab) {
            Some(i) => i,
            None => {
                // reuse the active function tab (like a browser) unless it is pinned elsewhere
                match l.tabs.get(l.active) {
                    Some(TabKind::Function(_)) if record => {
                        l.tabs[l.active] = tab;
                        l.active
                    }
                    _ => {
                        l.tabs.push(tab);
                        l.tabs.len() - 1
                    }
                }
            }
        };
        l.active = at;
        l.list.scroll_to = Some(fr);
        if rva != fr {
            if let Some(f) = l.fns.get_mut(&fr) {
                f.sel_item = None;
                f.pending_addr = Some(rva);
            }
        }
        self.settings.last_function = crate::util::hex(fr);
    }

    /// Show a data address in the Data tab: the listing by default, or the hex view when that is what the tab shows.
    fn goto_data(&mut self, rva: u64, record: bool) {
        let Screen::Main(l) = &mut self.screen else { return };
        if record {
            l.history.push(rva);
        }
        l.extra.hex.addr_text = crate::util::hex(l.md.image_base + rva);
        if !l.tabs.contains(&TabKind::Hex) {
            l.tabs.push(TabKind::Hex);
        }
        l.active = l.tabs.iter().position(|t| *t == TabKind::Hex).unwrap_or(0);
        match l.extra.hex.view {
            DataView::Listing => self.read_listing(rva),
            DataView::Hex => self.read_hex(rva),
        }
    }

    /// Switch the Data tab's view, reading the current address in the new one when it has not been.
    pub fn set_data_view(&mut self, v: DataView) {
        let Screen::Main(l) = &mut self.screen else { return };
        let h = &mut l.extra.hex;
        h.view = v;
        match v {
            DataView::Hex => {
                let at = h.listing.sel.unwrap_or(h.listing.focus);
                let shown = h.bytes.ready().is_some() && at >= h.base && at < h.base + h.size as u64;
                if h.listing.doc.ready().is_some() && !shown {
                    self.read_hex(at);
                } else if shown {
                    h.cursor = Some((at - h.base) as usize);
                    h.anchor = None;
                }
            }
            DataView::Listing => {
                let at = h.cursor.map(|c| h.base + c as u64);
                let covered = h.listing.doc.ready().map(|d| at.map(|a| a >= d.base && a < d.base + d.bytes.len() as u64).unwrap_or(true)).unwrap_or(false);
                match at {
                    Some(a) if !covered => self.read_listing(a),
                    Some(a) => { h.listing.sel = Some(a); h.listing.scroll_to = Some((a, false)); }
                    None => {}
                }
            }
        }
    }

    pub fn open_beside(&mut self, rva: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        let Some(f) = l.md.containing(rva).map(|f| f.rva) else { return };
        let (new, old) = (TabKind::Function(f), l.tabs.get(l.active).copied());
        if !l.tabs.contains(&new) { l.tabs.push(new); }
        if let Some(old) = old.filter(|o| *o != new) { l.beside = Some((new, old)); }
        self.goto(rva);
    }

    pub fn open_tab(&mut self, t: TabKind) {
        let Screen::Main(l) = &mut self.screen else { return };
        if let TabKind::Function(r) = t {
            self.goto(r);
            return;
        }
        if !l.tabs.contains(&t) {
            l.tabs.push(t);
        }
        l.active = l.tabs.iter().position(|x| *x == t).unwrap_or(0);
        if let TabKind::Table(id) = t {
            self.load_table(id, false);
        }
    }

    pub fn back(&mut self) {
        if let Some(r) = self.loaded().and_then(|l| l.history.back()) {
            self.goto_inner(r, false);
        }
    }
    pub fn forward(&mut self) {
        if let Some(r) = self.loaded().and_then(|l| l.history.forward()) {
            self.goto_inner(r, false);
        }
    }

    /// Start whatever the visible function tab needs and does not have yet.
    /// Load what the functions on screen need: the active one, and those in view beside it.
    pub fn ensure_visible(&mut self) {
        let Screen::Main(l) = &mut self.screen else { return };
        let mut v: Vec<TabKind> = l.tabs.get(l.active).copied().into_iter().collect();
        for t in &l.in_view { if !v.contains(t) && l.tabs.contains(t) { v.push(*t); } }
        for t in v { if let TabKind::Function(r) = t { self.ensure_function(r); } }
    }

    fn ensure_function(&mut self, rva: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        let md = l.md.clone();
        let names = l.names.clone();
        let module = md.name.clone();
        let jobs = self.jobs.clone();
        let seed_opts = l.last_opts.clone();   // a newly-opened function inherits the sticky decompile options
        let st = l.fns.entry(rva).or_insert_with(|| { let mut s = FnState::new(); s.opts = seed_opts; s });
        let key = st.opts.key_for(&module);
        if st.decomp_key != key && !matches!(st.decomp, Slot::Loading { .. }) {
            st.decomp = Slot::Empty;
        }
        let want_code = matches!(st.mode, FnMode::Code | FnMode::Split);
        let want_asm = !matches!(st.mode, FnMode::Code);
        if want_code && st.decomp.is_empty() {
            st.decomp_key = key.clone();
            let c = spawn_decompile(&jobs, st, &md, &names, rva, Want::First);
            st.decomp.start(c);
        }
        let _ = want_asm;
        if st.disasm.is_empty() {
            let (m, md2) = (module.clone(), md.clone());
            let mm = module.clone();
            let c = jobs.spawn(
                format!("Disassembling {}", md.name_of(rva)),
                move |be, c| {
                    let text = loaders::disassemble(be, &m, rva, c)?;
                    let size = md2.find(rva).map(|f| f.size as u64).unwrap_or(0);
                    let d = disasm::parse(&text, rva, size, md2.image_base);
                    let cfg = graph::build_cfg(&d);
                    Ok(Arc::new(DisasmDoc { d, cfg }))
                },
                move |core, r| {
                    let Some(l) = core.module(&mm) else { return };
                    if let Some(st) = l.fns.get_mut(&rva) {
                        st.disasm.set(r);
                    }
                },
            );
            st.disasm.start(c);
        }
        macro_rules! side {
            ($field:ident, $label:expr, $work:expr) => {
                if st.$field.is_empty() {
                    let (m, mm) = (module.clone(), module.clone());
                    let c = jobs.spawn($label, move |be, c| $work(be, &m, rva, c), move |core, r| {
                        let Some(l) = core.module(&mm) else { return };
                        if let Some(st) = l.fns.get_mut(&rva) {
                            st.$field.set(r);
                        }
                    });
                    st.$field.start(c);
                }
            };
        }
        {
            side!(callers, "Callers", |be: &crate::rm::Backend, m: &str, r, c| detail::related(be, m, r, true, c));
            side!(callees, "Callees", |be: &crate::rm::Backend, m: &str, r, c| detail::related(be, m, r, false, c));
            side!(xrefs, "References", |be: &crate::rm::Backend, m: &str, r, c| detail::xrefs_to(be, m, r, c));
            side!(strings, "Strings used", |be: &crate::rm::Backend, m: &str, r, c| detail::strings_used(be, m, r, c));
            side!(annot, "Notes", |be: &crate::rm::Backend, m: &str, r, c| detail::annotation(be, m, r, c));
        }
    }

    /// The same function again, with what changed in the store since; its present text stays until then.
    pub fn redecompile_quietly(&mut self, module: &str, rva: u64) {
        let jobs = self.jobs.clone();
        let Some(l) = self.module(module) else { return };
        let (md, names) = (l.md.clone(), l.names.clone());
        if let Some(st) = l.fns.get(&rva) { spawn_decompile(&jobs, st, &md, &names, rva, Want::Again); }
    }

    pub fn reload_fn(&mut self, rva: u64) {
        if let Some(l) = self.loaded() {
            let old = l.fns.remove(&rva);
            let mut n = FnState::new();
            if let Some(o) = old {
                n.mode = o.mode;
                n.opts = o.opts;
                n.show_hints = o.show_hints;
                n.code_view = o.code_view;
                n.asm_view = o.asm_view;
                // the new list begins with the function itself
                if let Some(d) = o.disasm.ready() { n.asm_view.put(o.asm_view.row - d.d.own.start as f32); }
                n.focus = o.focus;
                n.drawn = o.drawn;
            }
            l.fns.insert(rva, n);
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Want {
    /// Nothing is on screen yet: a first version will do for now.
    First,
    /// Something it says has changed.
    Again,
    /// A first version is on screen: the complete one.
    Complete,
}

/// One at a time: each leaves what it found in the cache, and the next has less to do.
static COMPLETING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Decompile `rva` in the background. Unless it is the first: a renewed text replaces the one on screen when it is ready, in the same place.
fn spawn_decompile(jobs: &super::jobs::Jobs, st: &FnState, md: &Arc<crate::model::ModuleData>, names: &Arc<std::collections::HashMap<String, u64>>, rva: u64, want: Want) -> crate::rm::Cancel {
    let quiet = want != Want::First;
    let (module, key) = (md.name.clone(), st.decomp_key.clone());
    let (m, md2, nm, o) = (module.clone(), md.clone(), names.clone(), st.opts.clone());
    let mm = module.clone();
    jobs.spawn(
        format!("Decompiling {}", md.name_of(rva)),
        move |be, c| {
            let _turn = (want == Want::Complete).then(|| COMPLETING.lock().unwrap_or_else(|e| e.into_inner()));
            let (text, lm, preview) = loaders::decompile_mapped(be, &m, rva, &o, md2.image_base, want != Want::Complete, c)?;
            let lib_rvas: std::collections::HashSet<u64> = md2.funcs.iter().filter(|f| f.is_lib()).map(|f| f.rva).collect();
            let sym = Symbols { image_base: md2.image_base, names: &nm, image_size: md2.image_size, lib_rvas: Some(&lib_rvas) };
            let mut doc = DecompDoc::new(text.clone(), lex::lex_text(&text, &sym)).with_linemap(lm);
            doc.preview = preview;
            Ok(Arc::new(doc))
        },
        move |core, r: Result<Arc<DecompDoc>, _>| {
            let more = r.as_ref().is_ok_and(|d| d.preview);
            let jobs = core.jobs.clone();
            let Some(l) = core.module(&mm) else { return };
            let (md, names) = (l.md.clone(), l.names.clone());
            let fm = l.md.numfmt.clone();
            if let Some(st) = l.fns.get_mut(&rva) {
                if st.decomp_key != key { return; }
                let old = st.decomp.ready().map(|d| d.lines.len());
                let complete = st.decomp.ready().is_some_and(|d| !d.preview);
                if quiet && r.is_err() && want == Want::Complete { if let Some(d) = st.decomp.ready() { let mut d = (**d).clone(); d.preview = false; st.decomp = Slot::Ready(Arc::new(d)); } }
                if quiet && (r.is_err() || old.is_none()) { return; }   // the text on screen stays / is being replaced anyway
                if more { spawn_decompile(&jobs, st, &md, &names, rva, Want::Complete); }
                if more && complete { return; }   // better than a first version
                st.decomp.set(r);
                // keep the CLI's text; show it with the number formats applied
                st.decomp_raw = st.decomp.ready().cloned();
                if let Some(d) = st.decomp_raw.as_ref().and_then(|raw| crate::model::numfmt::apply_doc(raw, &fm)) { st.decomp = Slot::Ready(Arc::new(DecompDoc { preview: more, ..d })); }
                // the same lines with another name in them: everything keeps its place
                if quiet && old == st.decomp.ready().map(|d| d.lines.len()) { return; }
                // a new text: positions in the old one mean nothing now
                st.code_sel.clear();
                st.collapsed.clear();
                st.link.asm_items.clear();
                st.link.code_lines.clear();
                st.link.preview_asm.clear();
                st.link.preview_code.clear();
                st.link.status.clear();
                st.link.last_code = Default::default();
                if let (Some(ip), Some(doc)) = (st.inspection_anchor.take(), st.decomp.ready()) {
                    if let Some(hit) = doc.linemap.as_ref().and_then(|lm| lm.rev.get(&ip)) {
                        st.scroll_to_line = Some(hit.primary);
                        // A nearest-only association may help with scrolling, but is not a selection.
                        if hit.kind != 'n' && hit.primary < doc.lines.len() {
                            let sd = super::seldocs::CodeSel::new(doc, st.show_hints, &st.collapsed);
                            st.code_sel.press(&sd, crate::model::textsel::Pos::new(hit.primary, 0), 1, false);
                            st.sel_line = Some(hit.primary);
                        }
                    }
                }
            }
        },
    )
}
