//! Class association behaviour: loading the class list and one class, "Go to constructor", assigning functions to classes
//! (with undo / redo), and the inference proposals. Everything is written through the CLI (`class assign`, `class define`, ...).
use super::class_state::*;
use super::core::*;
use super::slot::Slot;
use super::tabs::{TabKind, TableId};
use crate::model::classes::*;
use std::sync::Arc;

impl Core {
    pub fn class_act(&mut self, a: ClassAct) {
        match a {
            ClassAct::Open(n) => self.open_class(n),
            ClassAct::GotoCtor(n) => self.go_member(n, true),
            ClassAct::GotoDtor(n) => self.go_member(n, false),
            ClassAct::BeginAssign(f) => self.begin_assign(f),
            ClassAct::Assign(form) => self.do_assign(form),
            ClassAct::Unassign(f, c) => self.do_unassign(f, c),
            ClassAct::Reload => self.reload_classes(),
            ClassAct::LoadIndex => self.ensure_classes(),
            ClassAct::Prefetch(n) => self.ensure_class_detail(&n),
            ClassAct::Layout(n) => self.ensure_class_layout(&n),
            ClassAct::Infer => self.run_infer(),
            ClassAct::ApplyAllProposals => self.apply_proposals(),
            ClassAct::Accept(f, c, r, s) => self.accept_proposal(f, c, r, s),
            ClassAct::ClearSelection => {
                if let Some(l) = self.loaded() {
                    l.extra.classes.multi.clear();
                    l.extra.classes.multi_anchor = None;
                }
            }
        }
    }

    /// Load the module-wide class list and function -> class map once (the first run scans constructors, then it is cached by the CLI).
    pub fn ensure_classes(&mut self) {
        let Screen::Main(l) = &mut self.screen else { return };
        let cs = &mut l.extra.classes;
        if !cs.index.is_empty() {
            return;
        }
        let module = l.md.name.clone();
        let m2 = module.clone();
        let c = self.jobs.spawn(
            "Finding classes (the first time this scans constructors)",
            move |be, c| Ok(Arc::new(ClassIndex::parse(&be.cli_json(&["classes", &m2, "--members", "--functions", "--json"], c)?))),
            move |core, r| {
                if let Some(l) = core.module(&module) {
                    l.extra.classes.index.set(r);
                    l.extra.classes.visible_key = Default::default();
                    l.list.dirty = true;
                }
            },
        );
        if let Screen::Main(l) = &mut self.screen {
            l.extra.classes.index.start(c);
        }
    }

    pub fn reload_classes(&mut self) {
        if let Some(l) = self.loaded() {
            let cs = &mut l.extra.classes;
            cs.index = Slot::Empty;
            cs.details.clear();
            cs.layouts.clear();
            cs.visible_key = Default::default();
        }
        self.ensure_classes();
    }

    pub fn open_class(&mut self, name: String) {
        let Screen::Main(l) = &mut self.screen else { return };
        let tab = TabKind::Table(TableId::Classes);
        if !l.tabs.contains(&tab) {
            l.tabs.push(tab);
        }
        l.active = l.tabs.iter().position(|t| *t == tab).unwrap_or(0);
        l.extra.classes.selected = Some(name.clone());
        self.ensure_classes();
        self.ensure_class_detail(&name);
    }

    pub fn ensure_class_detail(&mut self, name: &str) {
        let Screen::Main(l) = &mut self.screen else { return };
        if l.extra.classes.details.get(name).map(|s| !s.is_empty()).unwrap_or(false) {
            return;
        }
        let (module, cls) = (l.md.name.clone(), name.to_string());
        let (m2, c2, key) = (module.clone(), cls.clone(), cls.clone());
        let c = self.jobs.spawn(
            format!("Loading class {cls}"),
            move |be, c| Ok(Arc::new(ClassDetail::parse(&be.cli_json(&["class", &m2, &c2, "--methods", "--tree", "--json"], c)?))),
            move |core, r| {
                let name = key.clone();
                if let Some(l) = core.module(&module) {
                    l.extra.classes.details.entry(key).or_default().set(r);
                }
                core.after_detail(&name);
            },
        );
        if let Screen::Main(l) = &mut self.screen {
            l.extra.classes.details.entry(name.to_string()).or_default().start(c);
        }
    }

    pub fn ensure_class_layout(&mut self, name: &str) {
        let Screen::Main(l) = &mut self.screen else { return };
        if l.extra.classes.layouts.get(name).map(|s| !s.is_empty()).unwrap_or(false) {
            return;
        }
        let (module, cls) = (l.md.name.clone(), name.to_string());
        let (m2, c2, key) = (module.clone(), cls.clone(), cls.clone());
        let c = self.jobs.spawn(
            format!("Reading the layout of {cls}"),
            move |be, c| {
                let d = ClassDetail::parse(&be.cli_json(&["class", &m2, &c2, "--layout", "--json"], c)?);
                Ok(Arc::new(d.layout.unwrap_or_default()))
            },
            move |core, r| {
                if let Some(l) = core.module(&module) {
                    l.extra.classes.layouts.entry(key).or_default().set(r);
                }
            },
        );
        if let Screen::Main(l) = &mut self.screen {
            l.extra.classes.layouts.entry(name.to_string()).or_default().start(c);
        }
    }

    /// A class detail arrived: finish a pending "go to constructor / destructor".
    fn after_detail(&mut self, name: &str) {
        let Some(l) = self.loaded() else { return };
        let Some((want, ctor)) = l.extra.classes.pending_goto.clone() else { return };
        if want == name {
            l.extra.classes.pending_goto = None;
            self.go_member(want, ctor);
        }
    }

    /// Jump to the constructor (or destructor) of a class: straight there when there is one candidate, a chooser when there are several.
    pub fn go_member(&mut self, name: String, ctor: bool) {
        let Screen::Main(l) = &mut self.screen else { return };
        let d = match l.extra.classes.details.get(&name) {
            Some(Slot::Ready(d)) => d.clone(),
            Some(Slot::Loading { .. }) => {
                l.extra.classes.pending_goto = Some((name, ctor));
                return;
            }
            _ => {
                l.extra.classes.pending_goto = Some((name.clone(), ctor));
                self.ensure_class_detail(&name);
                return;
            }
        };
        let cands = if ctor { d.ctor_candidates() } else { d.dtor_candidates() };
        let what = if ctor { "constructor" } else { "destructor" };
        match cands.len() {
            0 => self.toast(format!("No {what} found for {name}. Pick a function and use 'Assign to class...' to set it.")),
            1 => {
                let r = cands[0].rva;
                self.goto(r);
            }
            _ => {
                let v: Vec<(u64, String, String)> = cands.iter().map(|m| (m.rva, m.name.clone(), format!("{}  {}/{}{}", m.role, if m.user { "user" } else { &m.source }, m.conf, if m.evidence.starts_with("inlined") { "  (inlined)" } else { "" }))).collect();
                if let Some(l) = self.loaded() {
                    l.extra.classes.chooser = Some((name, ctor, v));
                }
            }
        }
    }

    pub fn begin_assign(&mut self, fns: Vec<u64>) {
        let Screen::Main(l) = &mut self.screen else { return };
        let fns = if fns.is_empty() { l.current.into_iter().collect() } else { fns };
        if fns.is_empty() {
            return;
        }
        let mut form = AssignForm { fns: fns.clone(), ..Default::default() };
        if let Slot::Ready(ix) = &l.extra.classes.index {
            if let Some((c, f)) = fns.first().and_then(|r| ix.class_of(*r)) {
                form.class = c.name.clone();
                form.role = RoleChoice::from_cli(&f.role);
                if f.slot >= 0 {
                    form.slot = f.slot.to_string();
                }
            } else if let Some(sel) = &l.extra.classes.selected {
                form.class = sel.clone();
            }
        }
        l.extra.classes.assign = Some(AssignDialog { form, error: String::new(), busy: false });
        self.ensure_classes();
    }
}
