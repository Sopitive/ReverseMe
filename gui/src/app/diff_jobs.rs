//! The Compare view's background work: the correspondence (builddiff / a match file), equivalence rows,
//! each side's decompile / calls / shape for the selected pair, the aligned text diff, symeq, and
//! name porting (`names import --from file`, `builddiff --port`). Every result is routed back into
//! `Core::diff` by the module pair it was asked for, so a stale answer never lands on a new comparison.
use super::core::*;
use super::diff::*;
use super::slot::Slot;
use crate::model::diff::*;
use crate::model::{detail, loaders, ModuleData};
use crate::rm::{Backend, Cancel, RmError};
use crate::util::{hex, jnum};
use std::collections::HashMap;
use std::sync::Arc;

/// A PowerPC (Xbox 360) image: builddiff and symeq are x64 only.
pub fn is_ppc(md: &ModuleData) -> bool {
    let l = |s: &str| s.to_ascii_lowercase();
    l(&md.open_path).ends_with(".xex") || l(&md.path).ends_with(".xexpe") || l(&md.name).ends_with(".xex")
}

/// The name both builds go by for builddiff's `<module>`: B's real file name (an alias link resolved), else its module name.
fn real_name(path: &str, module: &str) -> String {
    crate::util::real_path(path).ok().and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned())).filter(|s| !s.contains(' ')).unwrap_or_else(|| module.to_string())
}

fn bin_path(md: &ModuleData) -> String {
    if !md.path.is_empty() { md.path.clone() } else { md.open_path.clone() }
}

impl Core {
    fn diff_for(&mut self, a: &str, b: &str) -> Option<&mut DiffState> {
        self.diff.as_deref_mut().filter(|d| d.a_mod == a && d.b_mod == b)
    }

    fn diff_mods(&self) -> Option<(Arc<ModuleData>, Arc<ModuleData>)> {
        let d = self.diff.as_ref()?;
        Some((self.module_data(&d.a_mod)?, self.module_data(&d.b_mod)?))
    }

    pub fn run_builddiff(&mut self) {
        let Some((ma, mb)) = self.diff_mods() else { return };
        if is_ppc(&ma) || is_ppc(&mb) {
            return self.run_xdiff(ma, mb);
        }
        let (a, b) = (ma.name.clone(), mb.name.clone());
        let (pa, pb) = (bin_path(&ma), bin_path(&mb));
        let label = real_name(&pb, &b);
        self.log.push(format!("builddiff {} --a {} --b {} --json", label, pa, pb));
        let (a2, b2) = (a.clone(), b.clone());
        let c = self.jobs.spawn(
            format!("builddiff {a} -> {b}"),
            move |be, c| {
                let v = be.cli_json(&["builddiff", &label, "--a", &pa, "--b", &pb, "--json"], c)?;
                parse_builddiff(&v, &format!("builddiff {} -> {}", a2, b2)).map_err(|e| RmError::new("builddiff --json", e))
            },
            move |core, r| {
                let Some(d) = core.diff_for(&a, &b) else { return };
                d.note = String::new();
                d.corr.set(r.map(Arc::new));
                d.reset_view();
            },
        );
        if let Some(d) = self.diff.as_mut() { d.corr.start(c); }
    }

    /// An Xbox 360 .xex on either side: builddiff compares instructions, so match from the decompiler's IR
    /// instead (`xdiff`). The first run fingerprints each build once -- tens of minutes for ~100k functions,
    /// in several processes -- and caches it; later runs take seconds.
    fn run_xdiff(&mut self, ma: Arc<ModuleData>, mb: Arc<ModuleData>) {
        let (a, b) = (ma.name.clone(), mb.name.clone());
        let pa = if ma.open_path.is_empty() { bin_path(&ma) } else { ma.open_path.clone() };
        let pb = if mb.open_path.is_empty() { bin_path(&mb) } else { mb.open_path.clone() };
        let label = b.clone();
        self.log.push(format!("xdiff {} --a {} --b {} --json", label, pa, pb));
        self.toast("Cross-architecture match: the first run fingerprints both builds (can take 30+ minutes); later runs are quick");
        let (a2, b2) = (a.clone(), b.clone());
        let c = self.jobs.spawn(
            format!("xdiff {a} -> {b} (first run: fingerprinting both builds)"),
            move |be, c| {
                let t = be.cli_long(&["xdiff", &label, "--a", &pa, "--b", &pb, "--json"], c, 4 * 3600)?;
                let v: serde_json::Value = serde_json::from_str(t.trim()).map_err(|e| RmError::new("xdiff --json", e.to_string()))?;
                parse_builddiff(&v, &format!("xdiff {} -> {}", a2, b2)).map_err(|e| RmError::new("xdiff --json", e))
            },
            move |core, r| {
                let Some(d) = core.diff_for(&a, &b) else { return };
                d.note = String::new();
                d.corr.set(r.map(Arc::new));
                d.reset_view();
            },
        );
        if let Some(d) = self.diff.as_mut() { d.corr.start(c); }
    }

    pub fn load_match_file(&mut self, path: String) {
        let Some((ma, mb)) = self.diff_mods() else { return };
        let (a, b) = (ma.name.clone(), mb.name.clone());
        let label = format!("match file {}", crate::util::file_name(&path));
        let p2 = path.clone();
        let c = self.jobs.spawn(
            format!("Reading {}", crate::util::file_name(&path)),
            move |_be, _c| {
                let text = std::fs::read_to_string(&p2).map_err(|e| RmError::new(format!("read {p2}"), e.to_string()))?;
                let corr = parse_match_file(&text, &label).map_err(|e| RmError::new(format!("read {p2}"), e))?;
                // which way round does it fit? (a file names no modules: check its rvas against both tables)
                let starts = |md: &ModuleData| { let md = md.clone(); move |r: u64| md.index_of(r).is_some() };
                let (sa, sb) = (starts(&ma), starts(&mb));
                let (fa, fb) = fit(&corr, &sa, &sb);
                let (ga, gb) = fit(&corr, &sb, &sa);
                let mut note = format!("{}: {:.0}% of its A side starts a function of {}, {:.0}% of its B side one of {}", crate::util::file_name(&p2), fa * 100.0, ma.name, fb * 100.0, mb.name);
                let corr = if ga + gb > fa + fb + 0.5 {
                    note = format!("{} -- the file is the other way round ({:.0}% / {:.0}% when swapped), so its sides were exchanged", note, ga * 100.0, gb * 100.0);
                    corr.swapped()
                } else {
                    corr
                };
                if fa.max(ga) < 0.5 && fb.max(gb) < 0.5 {
                    note.push_str(" -- WARNING: most addresses are not function starts here: is this the right pair of modules?");
                }
                Ok((corr, note))
            },
            move |core, r| {
                let Some(d) = core.diff_for(&a, &b) else { return };
                match r {
                    Ok((corr, note)) => { d.note = note.clone(); d.corr = Slot::Ready(Arc::new(corr)); d.reset_view(); core.log.push(note); }
                    Err(e) => { d.corr.set(Err(e.clone())); core.fail(e); }
                }
            },
        );
        if let Some(d) = self.diff.as_mut() { d.corr.start(c); }
    }

    pub fn load_equiv(&mut self, path: String) {
        let Some((ma, mb)) = self.diff_mods() else { return };
        let (a, b) = (ma.name.clone(), mb.name.clone());
        let p2 = path.clone();
        self.jobs.spawn(
            format!("Reading {}", crate::util::file_name(&path)),
            move |_be, _c| {
                let text = std::fs::read_to_string(&p2).map_err(|e| RmError::new(format!("read {p2}"), e.to_string()))?;
                let set = parse_equiv(&text, &format!("rebuild test {}", crate::util::file_name(&p2))).map_err(|e| RmError::new(format!("read {p2}"), e))?;
                // which module are its rvas for?
                let n = set.rows.len().max(1) as f32;
                let fa = set.rows.keys().filter(|r| ma.index_of(**r).is_some()).count() as f32 / n;
                let fb = set.rows.keys().filter(|r| mb.index_of(**r).is_some()).count() as f32 / n;
                let (m, f) = if fb > fa { (mb.name.clone(), fb) } else { (ma.name.clone(), fa) };
                let mut note = format!("{}: {} -- keyed by {} ({:.0}% of its rows start a function there)", crate::util::file_name(&p2), set.summary(), m, f * 100.0);
                if f < 0.6 { note.push_str(" -- WARNING: few rows land on function starts: it may be for another build"); }
                Ok((m, set, note))
            },
            move |core, r| match r {
                Ok((m, set, note)) => {
                    core.log.push(note.clone());
                    core.toast(note.clone());
                    let Some(d) = core.diff_for(&a, &b) else { return };
                    d.equiv.retain(|(mm, s)| !(mm == &m && s.label == set.label));
                    d.equiv.push((m, Arc::new(set)));
                    d.rows_dirty = true;
                }
                Err(e) => core.fail(e),
            },
        );
    }

    pub fn run_symeq(&mut self) {
        let Some(d) = self.diff.as_ref() else { return };
        let Some((Some(a), Some(b))) = d.sel_pair() else { return };
        let (ma, mb) = (d.a_mod.clone(), d.b_mod.clone());
        let mut args: Vec<String> = vec!["symeq".into(), ma.clone(), hex(a), mb.clone(), hex(b)];
        for (k, v) in [("--dllA", &d.symeq_dll_a), ("--dllB", &d.symeq_dll_b), ("--map", &d.symeq_map)] {
            if !v.trim().is_empty() { args.push(k.into()); args.push(v.trim().into()); }
        }
        if d.symeq_effects { args.push("--effects".into()); }
        if let Some((x, y)) = self.diff_mods() {
            if is_ppc(&x) || is_ppc(&y) {
                self.toast("symeq summarises x64 code; one side of this pair is PowerPC");
            }
        }
        self.log.push(format!("reverseme {}", args.join(" ")));
        let c = self.jobs.spawn(
            format!("symeq {} / {}", hex(a), hex(b)),
            move |be, c| {
                let a2: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                let (out, code) = be.cli_status(&a2, c)?;
                Ok(parse_symeq(&out, code))
            },
            move |core, r| {
                let Some(d) = core.diff_for(&ma, &mb) else { return };
                d.symeq.entry((a, b)).or_default().set(r);
                d.rows_dirty |= d.filter.show == Show::Divergent;
            },
        );
        if let Some(d) = self.diff.as_mut() { d.symeq.entry((a, b)).or_default().start(c); }
    }

    /// Port A's names onto B for the preview's writing rows: one `names <B> import --from file` per
    /// confidence (dry run first if asked), then B's names are re-read in place.
    pub fn port_run(&mut self, dry: bool) {
        let Some(d) = self.diff.as_ref() else { return };
        let Some(c) = d.corr.ready().cloned() else { return };
        let Some(ps) = d.port.as_ref() else { return };
        let files = port_files(&ps.rows, &d.a_mod, c.kind);
        if files.is_empty() {
            self.toast("Nothing to port: no selected match gives B a new name");
            return;
        }
        let (ma, mb, force) = (d.a_mod.clone(), d.b_mod.clone(), ps.force);
        let by = format!("diff:{}", ma);
        let total: usize = files.iter().map(|f| f.2).sum();
        let mb2 = mb.clone();
        let c = self.jobs.spawn(
            if dry { format!("Checking {total} name(s) for {mb}") } else { format!("Porting {total} name(s) to {mb}") },
            move |be, c| {
                let mut report = String::new();
                for (k, (conf, json, n)) in files.iter().enumerate() {
                    let tmp = std::env::temp_dir().join(format!("reverseme-gui-port-{}-{}.json", std::process::id(), k));
                    std::fs::write(&tmp, json).map_err(|e| RmError::new("write port file", e.to_string()))?;
                    let tp = tmp.to_string_lossy().into_owned();
                    let mut a: Vec<&str> = vec!["names", &mb2, "import", "--from", "file", &tp, "--by", &by, "--confidence", conf.as_str()];
                    if dry { a.push("--dry-run"); }
                    if force { a.push("--force"); }
                    let r = be.cli(&a, c);
                    let _ = std::fs::remove_file(&tmp);
                    let out = r?;
                    report.push_str(&format!("-- {} name(s) at confidence {}{}\n", n, conf.as_str(), if dry { " (dry run)" } else { "" }));
                    for l in out.lines().filter(|l| l.starts_with("//")) { report.push_str(l.trim_start_matches("// ").trim_start_matches("//")); report.push('\n'); }
                }
                Ok(report)
            },
            move |core, r| {
                let ok = r.is_ok();
                if let Some(d) = core.diff_for(&ma, &mb) {
                    if let Some(ps) = d.port.as_mut() {
                        if dry { ps.dry.set(r.clone()); } else { ps.applied.set(r.clone()); }
                    }
                }
                match r {
                    Ok(t) => {
                        for l in t.lines() { core.log.push(l.to_string()); }
                        if !dry {
                            core.toast(format!("Ported {total} name(s) from {ma} to {mb} (by=diff:{ma})"));
                            core.refresh_names(&mb);
                        }
                    }
                    Err(e) => core.fail(e),
                }
                if ok && !dry {
                    if let Some(d) = core.diff_for(&ma, &mb) { d.side.clear(); d.tdiff.clear(); }
                }
            },
        );
        if let Some(ps) = self.diff.as_mut().and_then(|d| d.port.as_mut()) {
            if dry { ps.dry.start(c); } else { ps.applied.start(c); }
        }
    }

    /// `builddiff --port`: every annotation record of A onto its match in B, by builddiff's own rules
    /// (never over a name B has, SUSPECT skipped, a high record on a CHANGED function lowered).
    pub fn port_all(&mut self) {
        let Some((ma, mb)) = self.diff_mods() else { return };
        let (a, b) = (ma.name.clone(), mb.name.clone());
        let (pa, pb) = (bin_path(&ma), bin_path(&mb));
        let (a2, b2) = (a.clone(), real_name(&pb, &b));
        self.log.push(format!("builddiff {} --a {} --b {} --port", b2, pa, pb));
        let c = self.jobs.spawn(
            format!("builddiff --port {a} -> {b}"),
            move |be, c| be.cli(&["builddiff", &b2, "--a", &pa, "--b", &pb, "--port"], c),
            move |core, r| {
                if let Ok(t) = &r { for l in t.lines() { core.log.push(l.to_string()); } }
                let ok = r.is_ok();
                if let Some(d) = core.diff_for(&a2, &b) { d.port_all.set(r.clone()); d.port_all_confirm = false; }
                match r {
                    Ok(t) => {
                        let last = t.lines().rev().find(|l| l.contains("ported")).unwrap_or("done").trim_start_matches("// ").to_string();
                        core.toast(format!("builddiff --port: {last}"));
                    }
                    Err(e) => core.fail(e),
                }
                if ok { core.refresh_names(&b); if let Some(d) = core.diff_for(&a2, &b) { d.side.clear(); d.tdiff.clear(); } }
            },
        );
        if let Some(d) = self.diff_for(&a, &mb.name.clone()) { d.port_all.start(c); }
    }

    /// Each frame while Compare is on screen: rebuild the list after a filter change, and start what the
    /// selected pair still needs (both decompiles, calls, shapes; the text diff once both texts are in).
    pub fn ensure_diff(&mut self) {
        if !self.show_diff {
            return;
        }
        let Some((ma, mb)) = self.diff_mods() else { return };
        let names_a = self.module(&ma.name).map(|l| l.names.clone());
        let names_b = self.module(&mb.name).map(|l| l.names.clone());
        // a decompile this module already has on screen (default options) is reused, not asked for again
        let reuse = |core: &mut Core, m: &str, rva: u64| -> Option<Arc<Vec<String>>> {
            let l = core.module(m)?;
            let st = l.fns.get(&rva)?;
            let doc = st.decomp.ready()?;
            (st.decomp_key == crate::model::loaders::DecOpts::default().key_for(m)).then(|| Arc::new(doc.text.lines().map(String::from).collect()))
        };
        let sel = self.diff.as_ref().and_then(|d| d.sel_pair());
        let mut reused: Vec<((bool, u64), Arc<Vec<String>>)> = vec![];
        if let Some((pa, pb)) = sel {
            for (b_side, r) in [(false, pa), (true, pb)] {
                let Some(r) = r else { continue };
                let m = if b_side { &mb.name } else { &ma.name };
                let need = self.diff.as_ref().is_some_and(|d| d.side.get(&(b_side, r)).map_or(true, |s| s.text.is_empty()));
                if need {
                    if let Some(t) = reuse(self, m, r) { reused.push(((b_side, r), t)); }
                }
            }
        }
        let jobs = self.jobs.clone();
        let Some(d) = self.diff.as_deref_mut() else { return };
        if d.rows_dirty {
            if let Some(c) = d.corr.ready().cloned() {
                let dv = |p: &Pair| d.divergent(p);
                let cx = ListCtx { corr: &c, a_funcs: &ma.funcs, b_funcs: &mb.funcs, divergent: &dv };
                let rows = build_rows(&cx, &d.filter);
                d.rows = rows;
                d.rows_dirty = false;
                if d.sel.is_none() { d.sel = d.rows.first().copied(); }
            }
        }
        for (k, t) in reused { d.side.entry(k).or_default().text = Slot::Ready(t); }
        let Some((pa, pb)) = d.sel_pair() else { return };
        let (am, bm) = (d.a_mod.clone(), d.b_mod.clone());
        for (b_side, r) in [(false, pa), (true, pb)] {
            let Some(r) = r else { continue };
            let m = if b_side { bm.clone() } else { am.clone() };
            let sd = d.side.entry((b_side, r)).or_default();
            macro_rules! load {
                ($slot:ident, $label:expr, $work:expr) => {
                    if sd.$slot.is_empty() {
                        let (m1, am2, bm2) = (m.clone(), am.clone(), bm.clone());
                        let c = jobs.spawn($label, move |be, c| $work(be, &m1, r, c), move |core, res| {
                            if let Some(d) = core.diff_for(&am2, &bm2) {
                                if let Some(s) = d.side.get_mut(&(b_side, r)) { s.$slot.set(res); }
                            }
                        });
                        sd.$slot.start(c);
                    }
                };
            }
            load!(text, format!("Decompiling {} for Compare", hex(r)), |be: &Backend, m: &str, r: u64, c: &Cancel| loaders::decompile(be, m, r, &Default::default(), c).map(|t| Arc::new(t.lines().map(String::from).collect::<Vec<_>>())));
            load!(callees, "Callees for Compare", |be: &Backend, m: &str, r: u64, c: &Cancel| detail::related(be, m, r, false, c));
            load!(callers, "Callers for Compare", |be: &Backend, m: &str, r: u64, c: &Cancel| detail::related(be, m, r, true, c));
            load!(shape, "Function shape for Compare", |be: &Backend, m: &str, r: u64, c: &Cancel| load_shape(be, m, r, c));
        }
        // the aligned text diff, once both sides' text is in
        if let (Some(a), Some(b)) = (pa, pb) {
            if d.tdiff.get(&(a, b)).map_or(true, |s| s.is_empty()) {
                let ta = d.side.get(&(false, a)).and_then(|s| s.text.ready()).cloned();
                let tb = d.side.get(&(true, b)).and_then(|s| s.text.ready()).cloned();
                if let (Some(ta), Some(tb), Some(c)) = (ta, tb, d.corr.ready().cloned()) {
                    let (ma2, mb2, na, nb, mask) = (ma.clone(), mb.clone(), names_a.clone().unwrap_or_default(), names_b.clone().unwrap_or_default(), d.mask_addrs);
                    let (am2, bm2) = (am.clone(), bm.clone());
                    let job = jobs.spawn("Comparing the two decompiles", move |_be, _c| {
                        Ok(Arc::new(text_diff(&ta, &tb, &ma2, &mb2, &na, &nb, &c, mask)))
                    }, move |core, res| {
                        if let Some(d) = core.diff_for(&am2, &bm2) { d.tdiff.entry((a, b)).or_default().set(res); }
                    });
                    d.tdiff.entry((a, b)).or_default().start(job);
                }
            }
        }
    }
}

/// Resolve an identifier of one module's decompile to a function rva there: a real name, or sub_<VA>.
fn ident_rva(id: &str, names: &HashMap<String, u64>, md: &ModuleData) -> Option<u64> {
    if let Some(r) = names.get(id) { return Some(*r); }
    let h = id.strip_prefix("sub_")?;
    let va = u64::from_str_radix(h, 16).ok()?;
    let r = va.checked_sub(md.image_base)?;
    md.find(r).map(|f| f.rva)
}

/// Both decompiles' comparison keys -- every function reference of B rewritten to the name of its
/// counterpart in A (so a moved call compares equal) -- and the aligned line diff over them.
pub fn text_diff(ta: &[String], tb: &[String], ma: &ModuleData, mb: &ModuleData, na: &HashMap<String, u64>, nb: &HashMap<String, u64>, c: &Corr, mask: bool) -> TextDiff {
    let canon_a = |r: u64| -> String { ma.find(r).filter(|f| f.named).map(|f| f.name.replace("::", "__")).unwrap_or_else(|| format!("fn@{:x}", r)) };
    let ida = |id: &str| -> Option<String> { ident_rva(id, na, ma).map(canon_a) };
    let idb = |id: &str| -> Option<String> { ident_rva(id, nb, mb).and_then(|r| c.of_b(r)).map(|p| canon_a(p.a)) };
    let ka: Vec<String> = ta.iter().map(|l| norm_line(l, mask, &ida)).collect();
    let kb: Vec<String> = tb.iter().map(|l| norm_line(l, mask, &idb)).collect();
    let rows = line_diff(&ka, &kb);
    let stats = stats(&rows);
    let starts = change_starts(&rows);
    TextDiff { rows, stats, starts }
}

fn load_shape(be: &Backend, m: &str, r: u64, c: &Cancel) -> Result<Shape, RmError> {
    let base = format!(
        "SELECT f.size AS size, f.n_insns AS insns, f.n_blocks AS blocks, \
         (SELECT count(*) FROM xrefs x WHERE x.src_func=f.rva AND x.kind IN ('call','tail')) AS calls, \
         (SELECT count(DISTINCT s.string_rva) FROM string_refs s WHERE s.func=f.rva) AS strs{} FROM functions f WHERE f.rva={}",
        "{}", r
    );
    let with_imm = base.replace("{}", ", (SELECT count(DISTINCT i.imm) FROM immediates i WHERE i.func=f.rva) AS consts");
    let rows = match be.sql(m, &with_imm, c) {
        Ok(v) => v,
        Err(e) if e.cancelled => return Err(e),
        Err(_) => be.sql(m, &base.replace("{}", ""), c)?,
    };
    let Some(row) = rows.first() else { return Err(RmError::new("shape", format!("{} is not a function start in {m}", hex(r)))) };
    let n = |k: &str| jnum(&row[k]).unwrap_or(0);
    Ok(Shape { size: n("size"), insns: n("insns"), blocks: n("blocks"), calls: n("calls"), strings: n("strs"), consts: jnum(&row["consts"]) })
}
