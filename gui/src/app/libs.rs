//! Libraries tab behaviour: loading members, proposing names (`sdk names`), accepting / rejecting them, one undo step per batch.
use super::core::*;
use super::lib_state::*;
use super::slot::Slot;
use crate::model::libs::*;
use crate::util::hex;
use std::sync::Arc;

impl Core {
    pub fn libs_act(&mut self, a: LibAct) {
        match a {
            LibAct::Select(n) => self.lib_select(n),
            LibAct::LoadMembers(n) => self.ensure_lib_members(&n),
            LibAct::Propose(n) => self.propose_names(&n),
            LibAct::CancelPropose(n) => {
                if let Some(lp) = self.loaded().and_then(|l| l.extra.libs.props.get_mut(&n)) {
                    lp.slot.cancel();
                }
            }
            LibAct::Accept(n, rv) => self.accept_rows(&n, &rv, None),
            LibAct::AcceptAbove(n, min) => {
                let rv = self.pending_above(&n, min);
                self.accept_rows(&n, &rv, Some(format!("all proposals at confidence {:.2} or more", min)));
            }
            LibAct::Reject(n, rv) => self.set_decisions(&n, &rv, Decision::Rejected),
            LibAct::Restore(n, rv) => self.set_decisions(&n, &rv, Decision::Pending),
            LibAct::Edit(n, r, name) => self.accept_edited(&n, r, name),
            LibAct::FilterList(n) => self.filter_list_to(&n),
        }
    }

    pub fn lib_select(&mut self, name: String) {
        if let Some(l) = self.loaded() {
            let ls = &mut l.extra.libs;
            if ls.selected.as_ref() != Some(&name) {
                ls.sel.clear();
                ls.focus = None;
                ls.edit = None;
            }
            ls.selected = Some(name.clone());
            ls.dirty = true;
        }
        self.ensure_lib_members(&name);
    }

    /// The Library map / library list click: the function list shows only this library's functions.
    pub fn filter_list_to(&mut self, name: &str) {
        let Some(l) = self.loaded() else { return };
        let Some(i) = l.md.libs.iter().position(|x| x == name) else { return };
        l.list.chips = Default::default();
        l.list.chips.lib_only = (i + 1) as u8;
        l.list.text.clear();
        l.list.dirty = true;
    }

    pub fn ensure_lib_members(&mut self, lib: &str) {
        let Screen::Main(l) = &mut self.screen else { return };
        if l.extra.libs.members.get(lib).map(|s| !s.is_empty()).unwrap_or(false) {
            return;
        }
        let (module, name) = (l.md.name.clone(), lib.to_string());
        let (m2, n2, key) = (module.clone(), name.clone(), name.clone());
        let c = self.jobs.spawn(
            format!("Listing the functions of {name}"),
            move |be, c| Ok(Arc::new(Member::parse_all(&be.cli_json(&["sdk", "members", &m2, &n2, "--json"], c)?))),
            move |core, r| {
                if let Some(l) = core.module(&module) {
                    l.extra.libs.members.entry(key).or_default().set(r);
                    l.extra.libs.dirty = true;
                }
            },
        );
        if let Screen::Main(l) = &mut self.screen {
            l.extra.libs.members.entry(lib.to_string()).or_default().start(c);
        }
    }

    /// Run `sdk names` for one library in the background and keep its proposals.
    pub fn propose_names(&mut self, lib: &str) {
        let Screen::Main(l) = &mut self.screen else { return };
        let (module, name) = (l.md.name.clone(), lib.to_string());
        let typed = l.extra.libs.props.entry(name.clone()).or_default().reference.trim().to_string();
        // Version detection (`sdk detect`) may already have matched this library against a cached
        // reference build internally (tier 2 "probable") - reuse that SAME reference here by
        // default, rather than silently proposing almost nothing from the library's own tables
        // alone just because the user never typed a path into the optional field. An explicit
        // typed value always wins.
        let auto = if typed.is_empty() {
            l.extra.sdk.runs.ready().and_then(|runs| runs.iter().find(|r| r.sdk == name)).map(|r| r.version_ref_dir.clone()).unwrap_or_default()
        } else { String::new() };
        let reference = if typed.is_empty() { auto } else { typed };
        let (m2, n2, key, r2) = (module.clone(), name.clone(), name.clone(), reference.clone());
        let c = self.jobs.spawn(
            format!("Proposing names for {name}"),
            move |be, c| {
                let mut a: Vec<String> = vec!["sdk".into(), "names".into(), m2, n2, "--json".into()];
                if !r2.is_empty() {
                    // the reference-transfer verb calls its flag --ref; the older one --from
                    let help = be.cli(&["help", "sdk"], c).unwrap_or_default();
                    a.push(if help.contains("--ref ") || help.contains("--ref <") { "--ref" } else { "--from" }.into());
                    a.push(r2);
                }
                let args: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
                Ok(Arc::new(parse_names(&be.cli_json(&args, c)?)))
            },
            move |core, r| {
                if let Some(l) = core.module(&module) {
                    let lp = l.extra.libs.props.entry(key).or_default();
                    if let Ok(v) = &r {
                        lp.summary = String::new();
                        lp.decisions.clear();
                        lp.by_rva.clear();
                        for p in v.iter() {
                            lp.by_rva.entry(p.rva).or_insert_with(|| p.clone());
                        }
                    }
                    lp.slot.set(r);
                    l.extra.libs.refresh_proposed();
                }
            },
        );
        if let Screen::Main(l) = &mut self.screen {
            l.extra.libs.props.entry(lib.to_string()).or_default().slot.start(c);
        }
        self.ensure_lib_members(lib);
    }

    fn pending_above(&mut self, lib: &str, min: f32) -> Vec<u64> {
        let Some(l) = self.loaded() else { return vec![] };
        let (md, ls) = (l.md.clone(), &l.extra.libs);
        let Some(lp) = ls.props.get(lib) else { return vec![] };
        let mut v: Vec<u64> = lp.by_rva.values().filter(|p| p.conf >= min && lp.decisions.get(&p.rva) != Some(&Decision::Rejected) && md.find(p.rva).map(|f| !f.named).unwrap_or(false)).map(|p| p.rva).collect();
        v.sort();
        v
    }

    fn set_decisions(&mut self, lib: &str, rvas: &[u64], d: Decision) {
        let Some(l) = self.loaded() else { return };
        let lp = l.extra.libs.props.entry(lib.to_string()).or_default();
        for r in rvas {
            if d == Decision::Pending {
                lp.decisions.remove(r);
            } else {
                lp.decisions.insert(*r, d.clone());
            }
        }
        l.extra.libs.refresh_proposed();
    }

    fn accept_edited(&mut self, lib: &str, rva: u64, name: String) {
        if !super::edit::valid_name(&name) {
            self.fail(crate::rm::RmError::new("rename", format!("'{name}' is not a usable name. Use letters, digits and _ only.")));
            return;
        }
        if let Some(l) = self.loaded() {
            l.extra.libs.props.entry(lib.to_string()).or_default().decisions.insert(rva, Decision::Edited(name));
        }
        self.accept_rows(lib, &[rva], None);
    }

    /// Turn the chosen rows into a batch. Functions that already have a real name are skipped: those are never overwritten.
    pub fn accept_rows(&mut self, lib: &str, rvas: &[u64], label: Option<String>) {
        let Some(l) = self.loaded() else { return };
        let (md, ls) = (l.md.clone(), &l.extra.libs);
        let Some(lp) = ls.props.get(lib) else { return };
        let (mut items, mut locked) = (vec![], 0);
        for &r in rvas {
            let (Some(p), Some(f)) = (lp.by_rva.get(&r), md.find(r)) else { continue };
            if f.named {
                locked += 1;
                continue;
            }
            let new = match lp.decisions.get(&r) {
                Some(Decision::Edited(n)) => n.clone(),
                Some(Decision::Rejected) => continue,
                _ => p.name.clone(),
            };
            if !super::edit::valid_name(&new) {
                continue;
            }
            items.push(BatchItem { rva: r, old: f.name.clone(), new, conf: p.conf, evidence: format!("{} {}: {}", p.tier, lib, p.evidence) });
        }
        if items.is_empty() {
            self.toast(if locked > 0 { format!("{locked} of them already have a name you set; those are never overwritten") } else { "Nothing to accept".into() });
            return;
        }
        let label = label.unwrap_or_else(|| if items.len() == 1 { format!("name {}", items[0].new) } else { format!("{} names", items.len()) });
        self.apply_batch(NameBatch { lib: lib.to_string(), label, items }, true);
    }
}

pub fn conf_word(c: f32) -> &'static str {
    if c >= 0.8 { "high" } else if c >= 0.5 { "med" } else { "low" }
}

pub fn hex_of(r: u64) -> String {
    hex(r)
}
