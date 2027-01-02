//! The References panel: every "Xrefs to" answer is kept as a list of its own, so following one place, opening
//! another function or asking about something else does not lose it. Drawing is in ui/refs.rs.
use super::action::Action;
use super::core::{Core, Loaded};
use super::slot::Slot;
use crate::model::xrefs::{self, XrefQuery, XrefRow};
use std::collections::HashSet;

/// More than this and the oldest list goes.
const KEPT: usize = 24;

pub struct RefList {
    pub query: XrefQuery,
    pub rows: Slot<Vec<XrefRow>>,
    pub filter: String,
    /// Only this group of `group()`.
    pub only: Option<&'static str>,
    /// The place gone to last, and all those gone to (indices into the rows).
    pub sel: Option<usize>,
    pub seen: HashSet<usize>,
}

#[derive(Default)]
pub struct Refs {
    pub lists: Vec<RefList>,
    pub active: usize,
    /// Bring the panel to the front of its tabs / scroll to the selected row in the next frame.
    pub raise: bool,
    pub reveal: bool,
}

/// What a kind of reference means to a reader.
pub fn group(kind: &str) -> &'static str {
    let k = kind.to_ascii_lowercase();
    if k.contains("write") { "Writes" }
    else if k.contains("read") { "Reads" }
    else if k.contains("call") || k.starts_with("jmp") || k.starts_with("jump") || k.starts_with("tail") { "Calls" }
    else if k.contains("lea") || k.contains("addr") { "Address taken" }
    else if k == "data" || k.contains("table") || k.contains("slot") || k.contains("ptr") { "Pointers in data" }
    else { "Other uses" }
}

impl RefList {
    /// The rows that pass the filter, in the order of the list.
    pub fn shown(&self) -> Vec<usize> {
        let f = self.filter.to_lowercase();
        let hit = |s: &str| s.to_lowercase().contains(&f);
        self.rows.ready().into_iter().flatten().enumerate()
            .filter(|(_, x)| self.only.is_none_or(|g| group(&x.kind) == g) && (f.is_empty() || hit(&x.kind) || hit(&x.func) || hit(&x.text)))
            .map(|(i, _)| i).collect()
    }
}

impl Refs {
    pub fn current(&mut self) -> Option<&mut RefList> { self.lists.get_mut(self.active) }

    /// The list for `q` in front, made when there is none yet.
    fn open(&mut self, q: &XrefQuery) -> &mut RefList {
        let same = |a: &XrefQuery| match (a, q) { (XrefQuery::Addr(x, _), XrefQuery::Addr(y, _)) => x == y, _ => a == q };
        self.raise = true;
        self.active = match self.lists.iter().position(|l| same(&l.query)) {
            Some(i) => i,
            None => {
                if self.lists.len() >= KEPT { self.lists.remove(0).rows.cancel(); }
                self.lists.push(RefList { query: q.clone(), rows: Slot::Empty, filter: String::new(), only: None, sel: None, seen: HashSet::new() });
                self.lists.len() - 1
            }
        };
        &mut self.lists[self.active]
    }

    pub fn close(&mut self, i: usize) {
        if i >= self.lists.len() { return; }
        self.lists.remove(i).rows.cancel();
        if self.active > i || self.active >= self.lists.len() { self.active = self.active.saturating_sub(1); }
    }
}

/// Go to a row of the list in front. The list stays; the row is marked.
pub fn go(l: &mut Loaded, row: usize, acts: &mut Vec<Action>) {
    let Some(d) = l.extra.refs.current() else { return };
    let Some(x) = d.rows.ready().and_then(|r| r.get(row)).cloned() else { return };
    d.sel = Some(row);
    d.seen.insert(row);
    match (&d.query, x.line) {
        (XrefQuery::Local(f, _), Some(line)) => {
            let f = *f;
            acts.push(Action::Goto(f));
            if let Some(st) = l.fns.get_mut(&f) {
                st.scroll_to_line = Some(line);
                st.code_sel.clear();
                st.code_sel.active = true;
                st.code_sel.head = crate::model::textsel::Pos { line, col: 0 };
                st.code_sel.anchor = st.code_sel.head;
            }
        }
        _ => acts.push(Action::GotoAddr(x.at)),
    }
}

/// The next / previous shown row (F4, Shift+F4), around the ends.
pub fn step(l: &mut Loaded, back: bool, acts: &mut Vec<Action>) {
    let Some(d) = l.extra.refs.current() else { return };
    let shown = d.shown();
    if shown.is_empty() { return; }
    let n = shown.len();
    let at = match d.sel.and_then(|s| shown.iter().position(|x| *x == s)) {
        Some(i) => if back { (i + n - 1) % n } else { (i + 1) % n },
        None => if back { n - 1 } else { 0 },
    };
    l.extra.refs.reveal = true;
    go(l, shown[at], acts);
}

impl Core {
    /// Xrefs to (IDA X). A local's uses come from the function's own text at once; an address's references are a job.
    pub fn show_xrefs(&mut self, q: XrefQuery) {
        if self.loaded().is_none() { return; }
        self.settings.show_refs = true;
        let Some(l) = self.loaded() else { return };
        let kept = l.extra.refs.open(&q);
        // an answer that is there or on its way is used again; a local's line numbers change with the text
        if matches!(q, XrefQuery::Addr(..)) && (kept.rows.ready().is_some() || kept.rows.is_loading()) { return; }
        self.load_xrefs(q);
    }

    /// Read (again) what the list for `q` shows.
    pub fn load_xrefs(&mut self, q: XrefQuery) {
        let Some(l) = self.loaded() else { return };
        let (module, is_fn) = (l.md.name.clone(), matches!(&q, XrefQuery::Addr(r, _) if l.md.find(*r).is_some()));
        let local = match &q {
            XrefQuery::Local(f, name) => Some(l.fns.get(f).and_then(|s| s.decomp.ready()).map(|d| xrefs::local_uses(&d.plain, name)).unwrap_or_default()),
            _ => None,
        };
        let Some(d) = l.extra.refs.lists.iter_mut().find(|d| d.query == q) else { return };
        d.rows.cancel();
        d.sel = None;
        d.seen.clear();
        if let Some(rows) = local { d.rows.set(Ok(rows)); return; }
        let XrefQuery::Addr(rva, name) = q.clone() else { return };
        let m = module.clone();
        let cancel = self.jobs.spawn(
            format!("Xrefs to {name}"),
            move |be, c| xrefs::load(be, &m, rva, is_fn, c),
            move |core, r| if let Some(d) = core.module(&module).and_then(|l| l.extra.refs.lists.iter_mut().find(|d| d.query == q)) { d.rows.set(r); },
        );
        if let Some(d) = self.loaded().and_then(|l| l.extra.refs.lists.iter_mut().find(|d| d.query == XrefQuery::Addr(rva, name.clone()))) { d.rows.start(cancel); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn q(a: u64) -> XrefQuery { XrefQuery::Addr(a, format!("g{a}")) }

    #[test]
    fn lists_are_kept_found_again_and_closed() {
        let mut r = Refs::default();
        for a in 1..=3 { r.open(&q(a)); }
        assert_eq!((r.lists.len(), r.active), (3, 2));
        r.open(&XrefQuery::Addr(1, "renamed since".into()));
        assert_eq!((r.lists.len(), r.active), (3, 0), "one list for an address, whatever it is called");
        r.active = 2;
        r.close(0);
        assert_eq!(r.current().unwrap().query, q(3), "the one in front stays in front");
        r.close(1);
        r.close(0);
        r.close(0);
        assert!(r.current().is_none());
        for a in 0..40 { r.open(&q(a)); }
        assert_eq!((r.lists.len(), &r.lists[r.active].query), (KEPT, &q(39)));
    }

    #[test]
    fn kinds_have_readable_groups() {
        for (k, g) in [("read", "Reads"), ("data_write", "Writes"), ("call [ptr]", "Calls"), ("jmp", "Calls"), ("lea", "Address taken"), ("address-taken", "Address taken"), ("data", "Pointers in data"), ("vtable_slot", "Pointers in data"), ("use", "Other uses")] { assert_eq!(group(k), g, "{k}"); }
    }
}
