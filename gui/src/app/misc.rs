//! Table tabs, SQL console, hex reader, call graph, SDK map and help topics.
use super::core::*;
use super::extra::{CgNode, FnSlot, SdkRun};
use super::{sources, tabs::TableId};
use crate::util::{hex, jnum};

/// The listing window around a navigated address, how much a scroll to an edge adds, and the most it holds.
const LISTING_BEFORE: u64 = 0x800;
const LISTING_AFTER: u64 = 0x1800;
const LISTING_STEP: u64 = 0x1000;
const LISTING_MAX: u64 = 0x40000;

impl Core {
    pub fn load_table(&mut self, id: TableId, force: bool) {
        let Screen::Main(l) = &mut self.screen else { return };
        let ts = l.tables.entry(id).or_default();
        if ts.data.is_loading() || (!force && !ts.data.is_empty()) {
            return;
        }
        let module = l.md.name.clone();
        let m2 = module.clone();
        let c = self.jobs.spawn(format!("Loading {}", id.title()), move |be, c| sources::load(be, &m2, id, c), move |core, r| {
            if let Some(ts) = core.module(&module).and_then(|l| l.tables.get_mut(&id)) {
                ts.data.set(r);
                ts.view_key = Default::default();
            }
        });
        if let Screen::Main(l) = &mut self.screen {
            l.tables.entry(id).or_default().data.start(c);
        }
    }

    /// File > Import from IDA/Ghidra: run the `import` verb against the open module, off-thread,
    /// and show its summary in the Console. A real (non-dry) import reopens the module so the
    /// imported names, types and signatures show. See docs/IMPORT.md.
    pub fn run_import(&mut self, source: super::core::ImportSource, path: String, program: String, dry: bool, idalib: bool) {
        use super::core::ImportSource;
        // Reopen (after a real import) by the path the user opened, not the materialized cache (.xexpe).
        let (module, src_path) = match self.loaded() {
            Some(l) => (l.md.name.clone(), if l.md.open_path.is_empty() { l.md.path.clone() } else { l.md.open_path.clone() }),
            None => return,
        };
        let verb_desc = match source {
            ImportSource::Ida => format!("import {} --from ida {}{}", module, path, if idalib { " --idalib" } else { "" }),
            ImportSource::Ghidra => format!("import {} --from ghidra {} {}", module, path, program),
            ImportSource::Pdb => format!("import {} --from pdb {}", module, path),
            ImportSource::Unity => format!("import {} --from il2cpp {}", module, path),
            ImportSource::Map => format!("names import-map {} {}{}", module, path, if dry { "" } else { " --apply" }),
        };
        self.log.push(format!("{}{}", verb_desc, if dry && source != ImportSource::Map { "  (dry run)" } else if dry { "  (preview)" } else { "" }));
        self.settings.show_bottom = true; // reveal the Console so the summary is visible
        let m2 = module.clone();
        self.jobs.spawn("Importing", move |be, c| {
            let mut args: Vec<String> = match source {
                ImportSource::Map => vec!["names".into(), "import-map".into(), m2.clone(), path.clone()],
                _ => vec!["import".into(), m2.clone(), "--from".into(),
                          match source { ImportSource::Ghidra => "ghidra".into(), ImportSource::Pdb => "pdb".into(), ImportSource::Unity => "il2cpp".into(), _ => "ida".into() }, path.clone()],
            };
            match source {
                ImportSource::Ghidra => args.push(program.clone()),
                ImportSource::Ida if idalib => args.push("--idalib".into()),
                _ => {}
            }
            // `names import-map` writes with --apply (default is proposals only); `import` previews with --dry-run.
            match source {
                ImportSource::Map => { if !dry { args.push("--apply".into()); } }
                _ => { if dry { args.push("--dry-run".into()); } }
            }
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            be.cli(&refs, c)
        }, move |core, r| match r {
            Ok(out) => {
                for line in out.lines() {
                    core.log.push(line.to_string());
                }
                core.toast(if dry { "Import preview done - see Console" } else { "Import done" });
                if !dry && !src_path.is_empty() {
                    core.open_path_opts(src_path.clone(), true); // reload so imported names / types / signatures show
                }
            }
            Err(e) => core.fail(e),
        });
    }

    pub fn run_sql(&mut self) {
        let Screen::Main(l) = &mut self.screen else { return };
        let q = l.extra.sql.text.trim().to_string();
        if q.is_empty() {
            return;
        }
        if !l.extra.sql.history.contains(&q) {
            l.extra.sql.history.push(q.clone());
        }
        let module = l.md.name.clone();
        let (m2, q2) = (module.clone(), q);
        let t0 = std::time::Instant::now();
        let c = self.jobs.spawn("SQL query", move |be, c| crate::model::detail::sql_table(be, &m2, &q2, c), move |core, r| {
            if let Some(l) = core.module(&module) {
                l.extra.sql.elapsed_ms = t0.elapsed().as_millis();
                l.extra.sql.ts.data.set(r);
                l.extra.sql.ts.view_key = Default::default();
            }
        });
        if let Screen::Main(l) = &mut self.screen {
            l.extra.sql.ts.data.start(c);
        }
    }

    pub fn read_hex(&mut self, rva: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        let size = 512usize;
        l.extra.hex.base = rva & !0xF;
        l.extra.hex.size = size;
        l.extra.hex.cursor = Some((rva & 0xF) as usize);
        let (module, base, md) = (l.md.name.clone(), l.extra.hex.base, l.md.clone());
        let c = self.jobs.spawn("Reading bytes", move |be, c| {
            crate::model::listing::read_bytes(be, &md, base, size as u64, c)
        }, move |core, r| {
            if let Some(l) = core.module(&module) {
                l.extra.hex.bytes.set(r);
            }
        });
        if let Screen::Main(l) = &mut self.screen {
            l.extra.hex.bytes.start(c);
        }
    }

    /// Open the Data tab's listing at `rva`: a window around it, cut into data items (see `model::listing`).
    pub fn read_listing(&mut self, rva: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        let size = l.md.image_size.max(rva + 16);
        let lo = rva.saturating_sub(LISTING_BEFORE) & !0xF;
        let hi = (rva + LISTING_AFTER).min(size).max(rva + 16);
        let ls = &mut l.extra.hex.listing;
        ls.focus = rva;
        ls.sel = Some(rva);
        ls.keep_top = None;
        self.spawn_listing(lo, hi);
    }

    /// Grow the listing window (scrolled to its top or bottom edge), keeping the rows on screen where they are.
    pub fn grow_listing(&mut self, earlier: bool) {
        let Screen::Main(l) = &mut self.screen else { return };
        let size = l.md.image_size;
        let ls = &mut l.extra.hex.listing;
        if ls.doc.is_loading() || ls.doc.ready().is_none() || ls.hi - ls.lo >= LISTING_MAX {
            return;
        }
        let (lo, hi) = if earlier { (ls.lo.saturating_sub(LISTING_STEP) & !0xF, ls.hi) } else { (ls.lo, (ls.hi + LISTING_STEP).min(size.max(ls.hi))) };
        if (lo, hi) == (ls.lo, ls.hi) {
            return;
        }
        ls.keep_top = Some(ls.top_rva);
        self.spawn_listing(lo, hi);
    }

    fn spawn_listing(&mut self, lo: u64, hi: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        let md = l.md.clone();
        let ls = &mut l.extra.hex.listing;
        ls.doc.cancel();
        ls.lo = lo;
        ls.hi = hi;
        let focus = ls.focus;
        let module = md.name.clone();
        let c = self.jobs.spawn("Reading data", move |be, c| crate::model::listing::load(be, &md, lo, hi, focus, c).map(std::sync::Arc::new), move |core, r| {
            if let Some(l) = core.module(&module) {
                let ls = &mut l.extra.hex.listing;
                if let Ok(d) = &r {
                    ls.lo = d.base; // moved back when the window started inside a string
                    ls.hi = d.base + d.bytes.len() as u64;
                }
                ls.scroll_to = Some(match ls.keep_top.take() { Some(t) => (t, true), None => (ls.focus, false) });
                ls.doc.set(r);
            }
        });
        if let Screen::Main(l) = &mut self.screen {
            l.extra.hex.listing.doc.start(c);
        }
    }

    /// Read the data at `rva` as a table of function pointers (the `table` verb) for the Hex view's
    /// "function table" mode: each slot resolved to its function, clickable.
    pub fn read_fntable(&mut self, rva: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        l.extra.hex.fntable_base = rva;
        if l.extra.hex.fntable.is_loading() { return; }
        let module = l.md.name.clone();
        let m2 = module.clone();
        let c = self.jobs.spawn("Reading function table", move |be, c| {
            let v = be.run_json("table", &[&m2, &hex(rva), "--count", "4096"], c)?;
            let slots = v["slots"].as_array().map(|a| a.iter().filter_map(|s| {
                Some(FnSlot {
                    idx: s["slot"].as_u64().unwrap_or(0) as usize,
                    rva: jnum(&s["rva"]).unwrap_or(0),
                    name: s["name"].as_str().unwrap_or("").to_string(),
                    gist: s["gist"].as_str().unwrap_or("").to_string(),
                    is_fn: s["function"].as_bool().unwrap_or(false),
                })
            }).collect()).unwrap_or_default();
            Ok(slots)
        }, move |core, r| {
            if let Some(l) = core.module(&module) {
                l.extra.hex.fntable.set(r);
            }
        });
        if let Screen::Main(l) = &mut self.screen {
            l.extra.hex.fntable.start(c);
        }
    }

    pub fn load_callgraph(&mut self, rva: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        let st = l.extra.cg.entry(rva).or_default();
        if st.depth == 0 {
            st.depth = 2;
        }
        let depth = st.depth;
        st.loaded_key = (rva, depth);
        let module = l.md.name.clone();
        let m2 = module.clone();
        let c = self.jobs.spawn("Call graph", move |be, c| {
            let (t, d) = (hex(rva), depth.to_string());
            let down = be.cli_json(&["calltree", &m2, &t, "--depth", &d, "--max", "120", "--json"], c)?;
            let up = be.cli_json(&["calltree", &m2, &t, "--depth", &d, "--max", "120", "--in", "--json"], c)?;
            Ok(build_cg(&down, &up))
        }, move |core, r| {
            let Some(l) = core.module(&module) else { return };
            // `l.md` (the per-function library index, `Func::lib`) is only available here, in the
            // completion callback -- not inside the background job closure above -- so the node
            // list comes back with every `lib` at 0 and gets resolved in place right before it's
            // stored. `ModuleData::find` is an exact-rva binary search (`funcs` is rva-sorted); a
            // calltree node's rva is always a function's own start address, so no fallback to
            // `containing` is needed.
            let md = l.md.clone();
            let mut r = r;
            if let Ok((nodes, _)) = &mut r {
                for n in nodes.iter_mut() {
                    n.lib = md.find(n.rva).map(|f| f.lib).unwrap_or(0);
                }
            }
            if let Some(st) = l.extra.cg.get_mut(&rva) {
                st.nodes.set(r);
            }
        });
        if let Screen::Main(l) = &mut self.screen {
            l.extra.cg.entry(rva).or_default().nodes.start(c);
        }
    }

    pub fn load_types(&mut self, rva: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        let m2 = module.clone();
        let c = self.jobs.spawn("Types", move |be, c| crate::model::detail::types_text(be, &m2, rva, c), move |core, r| {
            if let Some(st) = core.module(&module).and_then(|l| l.fns.get_mut(&rva)) {
                st.types.set(r);
            }
        });
        if let Screen::Main(l) = &mut self.screen {
            if let Some(st) = l.fns.get_mut(&rva) {
                st.types.start(c);
            }
        }
    }

    pub fn load_triage(&mut self) {
        let Screen::Main(l) = &mut self.screen else { return };
        if l.extra.triage.is_loading() { return; }
        let module = l.md.name.clone();
        let m2 = module.clone();
        let c = self.jobs.spawn("Triage", move |be, c| be.cli_json(&["triage", &m2, "--json", "--cols", "160"], c), move |core, r| {
            if let Some(l) = core.module(&module) { l.extra.triage.set(r); }
        });
        if let Screen::Main(l) = &mut self.screen { l.extra.triage.start(c); }
        if self.verbs.contains("crypto") {
            let (module, m2) = (l_name(self), l_name(self));
            let c = self.jobs.spawn("Crypto constants", move |be, c| be.cli_json(&["crypto", &m2, "--json"], c), move |core, r| {
                if let Some(l) = core.module(&module) { l.extra.crypto.set(r); }
            });
            if let Screen::Main(l) = &mut self.screen { l.extra.crypto.start(c); }
        }
    }

    pub fn load_sdk(&mut self) {
        let Screen::Main(l) = &mut self.screen else { return };
        if l.extra.sdk.runs.is_loading() {
            return;
        }
        let module = l.md.name.clone();
        let m2 = module.clone();
        let c = self.jobs.spawn("SDK attribution", move |be, c| {
            let v = be.cli_json(&["sdk", "detect", &m2, "--json"], c)?;
            let mut out = vec![];
            for s in v["sdks"].as_array().cloned().unwrap_or_default() {
                let runs = s["runs"].as_array().map(|a| a.iter().filter_map(|r| Some((jnum(&r["rva_lo"])?, jnum(&r["rva_hi"])?))).collect()).unwrap_or_default();
                // `sdk detect`'s version is {tier, value, evidence, runner_up}, not a plain string
                // (libraries with no public source, e.g. Havok/FMOD, are honestly "unknown" - never
                // blank and never a guess dressed up as a real number).
                let vt = s["version"]["tier"].as_str().unwrap_or("unknown");
                let vv = s["version"]["value"].as_str();
                let version = match vv { Some(v) if vt != "unknown" => format!("{v} ({vt})"), _ => "unknown".into() };
                let version_evidence = s["version"]["evidence"].as_str().unwrap_or("").into();
                let version_ref_dir = s["version"]["ref_dir"].as_str().unwrap_or("").into();
                out.push(SdkRun { sdk: s["sdk"].as_str().unwrap_or("?").into(), kind: s["kind"].as_str().unwrap_or("").into(), members: jnum(&s["members"]).unwrap_or(0), bytes: jnum(&s["bytes"]).unwrap_or(0), runs, verdict: s["verdict"].as_str().unwrap_or("").into(), seeds: jnum(&s["strong_seeds"]).unwrap_or(0), version, version_evidence, version_ref_dir });
            }
            Ok(out)
        }, move |core, r| {
            if let Some(l) = core.module(&module) {
                l.extra.sdk.runs.set(r);
            }
        });
        if let Screen::Main(l) = &mut self.screen {
            l.extra.sdk.runs.start(c);
        }
    }

    pub fn load_help_topics(&mut self) {
        if !self.help_state.topics.is_empty() {
            return;
        }
        let c = self.jobs.spawn("Help topics", |be, c| {
            let mut v: Vec<(String, String)> = vec![];
            for (cmd, kind) in [("help", "verb"), ("topics", "topic"), ("howto", "recipe")] {
                let t = if kind == "topic" { be.run("help", &["topics"], false, c)?.text } else { be.run(cmd, &[], false, c)?.text };
                for line in t.lines() {
                    if line.starts_with("  ") && !line.starts_with("   ") {
                        let l = line.trim();
                        if let Some((id, desc)) = l.split_once(char::is_whitespace) {
                            v.push((format!("{kind}:{id}"), desc.trim().to_string()));
                        }
                    }
                }
            }
            Ok(v)
        }, |core, r| core.help_state.topics.set(r));
        self.help_state.topics.start(c);
    }

    pub fn load_help_body(&mut self, key: String) {
        self.help_state.current = key.clone();
        let (kind, id) = key.split_once(':').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or(("verb".into(), key.clone()));
        let c = self.jobs.spawn("Help", move |be, c| {
            let verb = if kind == "recipe" { "howto" } else { "help" };
            Ok(be.run(verb, &[&id], false, c)?.text)
        }, move |core, r| {
            if core.help_state.current == key {
                core.help_state.body.set(r);
            }
        });
        self.help_state.body.start(c);
    }
}

/// `0x180001170  49 83 F8 10 ...  |I...|` lines to bytes.
pub fn parse_hexdump(t: &str) -> Vec<u8> {
    let mut out = vec![];
    for line in t.lines() {
        if !line.starts_with("0x") {
            continue;
        }
        let body = line.split('|').next().unwrap_or("");
        for tok in body.split_whitespace().skip(1) {
            if tok.len() == 2 {
                if let Ok(b) = u8::from_str_radix(tok, 16) {
                    out.push(b);
                }
            }
        }
    }
    out
}

fn build_cg(down: &serde_json::Value, up: &serde_json::Value) -> (Vec<CgNode>, Vec<(usize, usize)>) {
    let mut nodes: Vec<CgNode> = vec![];
    let mut edges = vec![];
    let mut index: std::collections::HashMap<u64, usize> = Default::default();
    for (v, is_up) in [(down, false), (up, true)] {
        let mut stack: Vec<usize> = vec![];
        for n in v["nodes"].as_array().cloned().unwrap_or_default() {
            let (Some(rva), depth) = (jnum(&n["fn"]["rva"]), n["depth"].as_u64().unwrap_or(0) as usize) else { continue };
            let idx = *index.entry(rva).or_insert_with(|| {
                nodes.push(CgNode { rva, name: n["fn"]["name"].as_str().unwrap_or("").into(), depth: depth as u32, up: is_up && depth > 0, lib: 0 });
                nodes.len() - 1
            });
            stack.truncate(depth);
            if let Some(&p) = stack.last() {
                let e = if is_up { (idx, p) } else { (p, idx) };
                if !edges.contains(&e) {
                    edges.push(e);
                }
            }
            stack.push(idx);
        }
    }
    (nodes, edges)
}

#[cfg(test)]
mod tests {
    #[test]
    fn hexdump() {
        let t = "// hdr\n0x180001170  49 83 F8 10 72 3B 0F B6  D2 B8 01 01 01 01 0F AF  |I...r;..........|\nfloats: +0x2C";
        let b = super::parse_hexdump(t);
        assert_eq!(b.len(), 16);
        assert_eq!(b[0], 0x49);
    }
}

fn l_name(c: &Core) -> String { if let Screen::Main(l) = &c.screen { l.md.name.clone() } else { String::new() } }
