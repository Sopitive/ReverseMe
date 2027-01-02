//! The dockable window layout: which panes exist, where they are, and keeping that in step with the open tabs
//! (`Loaded::tabs` / `active`) and the panels switched on in the settings. Drawing is in ui/layout.rs.
//! Drag a tab to split, stack or float it. A panel that is hidden and shown again goes back to where it was.
use crate::app::tabs::TabKind;
use super::side::SideTab;
use egui::Rect;
use egui_dock::{DockState, Node, NodeIndex, Split, SurfaceIndex};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Serialize, Deserialize)]
pub enum Pane {
    Functions,
    /// What is known about the current function, one panel for each kind.
    Side(SideTab),
    /// In layouts saved before the side panels were separate: where they all go.
    Context,
    Console,
    /// The lists of references asked for (ui/refs.rs).
    Refs,
    HexEd,
    #[serde(skip)]
    Doc(TabKind),
    /// In a saved layout: where the documents go.
    Documents,
}

pub type State = DockState<Pane>;
pub const PANELS: [Pane; 10] = [Pane::Functions, Pane::Side(SideTab::Info), Pane::Side(SideTab::Calls), Pane::Side(SideTab::Xrefs), Pane::Side(SideTab::Strings),
                               Pane::Side(SideTab::Types), Pane::Side(SideTab::Notes), Pane::Console, Pane::Refs, Pane::HexEd];

/// Which panels show, in the order of PANELS. `side`: whether each of the six shows.
pub fn shown(functions: bool, side: impl Fn(SideTab) -> bool, console: bool, refs: bool, hexed: bool) -> [bool; 10] {
    PANELS.map(|p| match p { Pane::Functions => functions, Pane::Side(t) => side(t), Pane::Console => console, Pane::Refs => refs, Pane::HexEd => hexed, _ => false })
}

fn is_doc(p: &Pane) -> bool { matches!(p, Pane::Doc(_) | Pane::Documents) }

/// Where a panel was, said by its neighbours: they may have moved or gone when it comes back.
#[derive(Clone, Debug)]
enum Spot {
    /// Among these, in this order; and whether it was the one in front.
    With { mates: Vec<Pane>, front: bool },
    Beside { split: Split, share: f32, others: Vec<Pane> },
    Window(Rect),
}

#[derive(Default, Clone)]
pub struct Docks {
    pub loaded: bool,
    by_module: HashMap<String, Dock>,
    /// The last arrangement made by hand, without documents: what a newly opened module starts with.
    pub saved: Option<State>,
}

#[derive(Clone)]
pub struct Dock {
    pub state: State,
    /// Of the hidden panels, in the order they were hidden.
    spots: Vec<(Pane, Spot)>,
    active: Option<TabKind>,
}

/// Sizes a panel gets when it is shown for the first time, as a part of the window.
#[derive(Clone, Copy)]
pub struct Shares { pub left: f32, pub right: f32, pub bottom: f32 }

impl Docks {
    pub fn of(&mut self, module: &str) -> &mut Dock {
        if !self.by_module.contains_key(module) {
            let state = self.saved.clone().unwrap_or_else(|| DockState::new(vec![Pane::Documents]));
            self.by_module.insert(module.into(), Dock { state, spots: vec![], active: None });
        }
        self.by_module.get_mut(module).unwrap()
    }
    pub fn keep_only(&mut self, modules: &[String]) { self.by_module.retain(|m, _| modules.contains(m)); }
    pub fn reset(&mut self) { self.by_module.clear(); self.saved = None; }
}

/// The arrangement without documents, to save. None when there is nothing arranged in the main window.
pub fn to_save(s: &State) -> Option<State> {
    let mut placed = false;
    let mut out = s.clone();
    let docs: Vec<Pane> = out.iter_all_tabs().map(|(_, p)| *p).filter(is_doc).collect();
    for d in docs {
        let Some(at) = out.find_tab(&d) else { continue };
        if !placed && at.0.is_main() {
            if let Node::Leaf { tabs, .. } = &mut out[at.0][at.1] { tabs[at.2.0] = Pane::Documents; }
            placed = true;
        } else { out.remove_tab(at); }
    }
    // where things were drawn is worked out again; before the first drawing it is infinite, which JSON cannot hold
    for (_, n) in out.iter_all_nodes_mut() {
        match n { Node::Leaf { rect, viewport, .. } => { *rect = Rect::ZERO; *viewport = Rect::ZERO; } Node::Vertical { rect, .. } | Node::Horizontal { rect, .. } => *rect = Rect::ZERO, Node::Empty => {} }
    }
    placed.then_some(out)
}

pub fn load(json: &str) -> Option<State> {
    let mut s: State = serde_json::from_str(json).ok()?;
    let old: Vec<_> = s.iter_all_tabs().filter(|(_, p)| **p == Pane::Context).map(|(at, _)| at).collect();
    if let [(surface, node)] = old[..] {
        if let Node::Leaf { tabs, active, .. } = &mut s[surface][node] {
            let i = tabs.iter().position(|p| *p == Pane::Context)?;
            tabs.splice(i..=i, SideTab::ALL.map(Pane::Side));
            if active.0 > i { active.0 += SideTab::ALL.len() - 1; }
        }
    }
    let all: Vec<Pane> = s.iter_all_tabs().map(|(_, p)| *p).collect();
    let once = |p: Pane| all.iter().filter(|x| **x == p).count();
    let sound = once(Pane::Documents) == 1 && once(Pane::Context) == 0 && PANELS.iter().all(|p| once(*p) <= 1) && s.find_main_surface_tab(&Pane::Documents).is_some();
    sound.then_some(s)
}

fn panes_under(s: &State, surface: SurfaceIndex, n: NodeIndex) -> Vec<Pane> {
    if n.0 >= s[surface].len() { return vec![]; }
    match &s[surface][n] {
        Node::Leaf { tabs, .. } => tabs.clone(),
        Node::Empty => vec![],
        _ => { let mut v = panes_under(s, surface, n.left()); v.extend(panes_under(s, surface, n.right())); v }
    }
}

impl Dock {
    /// The wheel over a tab bar moves its tabs sideways. The dock itself does that only where the bar is empty: a tab under the pointer takes
    /// the hover. How far it can go is the dock's business, it clamps when it draws.
    pub fn wheel(&mut self, ctx: &egui::Context, bar: f32) {
        let (pos, d, zoom) = ctx.input(|i| (i.pointer.hover_pos(), i.smooth_scroll_delta, i.modifiers.command));
        let Some(pos) = pos.filter(|_| d != egui::Vec2::ZERO && !zoom) else { return };
        // a menu or a floating window may lie on top
        let over = ctx.layer_id_at(pos).filter(|l| l.order != egui::Order::Background);
        let window = over.and_then(|l| ctx.memory(|m| m.area_rect(l.id)));
        for (s, n) in self.state.iter_all_nodes_mut() {
            let Node::Leaf { rect, scroll, .. } = n else { continue };
            if !rect.with_max_y(rect.top() + bar).contains(pos) { continue; }
            if s.is_main() { if over.is_some() { continue; } } else if !window.is_some_and(|w| w.expand(1.0).contains_rect(*rect)) { continue; }
            *scroll += d.x + d.y;
            ctx.input_mut(|i| i.smooth_scroll_delta = egui::Vec2::ZERO);
            return;
        }
    }
    pub fn has(&self, p: Pane) -> bool { self.state.find_tab(&p).is_some() }

    /// Bring the layout in step with the open tabs, the active one, and the panels that should show.
    pub fn sync(&mut self, tabs: &[TabKind], active: Option<TabKind>, panels: [bool; 10], sh: Shares) {
        // new documents first, next to the one that was active: closing the last old one would lose the place
        for t in tabs {
            if self.has(Pane::Doc(*t)) { continue; }
            let beside = self.active.map(Pane::Doc).filter(|p| self.has(*p)).or_else(|| self.state.iter_all_tabs().map(|(_, p)| *p).find(is_doc));
            match beside.and_then(|p| self.state.find_tab(&p)) {
                Some((s, n, _)) => self.state[s][n].append_tab(Pane::Doc(*t)),
                None => self.beside_all(Split::Right, 0.7, Pane::Doc(*t)),
            }
        }
        let gone: Vec<Pane> = self.state.iter_all_tabs().map(|(_, p)| *p).filter(|p| match p { Pane::Doc(t) => !tabs.contains(t), Pane::Documents => !tabs.is_empty(), _ => false }).collect();
        for p in gone { self.take(p); }
        for (p, on) in PANELS.into_iter().zip(panels) {
            if !on && self.has(p) { if let Some(s) = self.spot(p) { self.spots.retain(|x| x.0 != p); self.spots.push((p, s)); } self.take(p); }
        }
        // several at once (leaving focus mode): the last one hidden first, so each finds the neighbours it had
        let mut back: Vec<Pane> = PANELS.into_iter().zip(panels).filter(|(p, on)| *on && !self.has(*p)).map(|x| x.0).collect();
        back.sort_by_key(|p| std::cmp::Reverse(self.spots.iter().position(|x| x.0 == *p)));
        for p in back { self.show(p, sh); }
        if active != self.active {
            self.active = active;
            if let Some(at) = active.and_then(|t| self.state.find_tab(&Pane::Doc(t))) {
                self.state.set_active_tab(at);
                self.state.set_focused_node_and_surface((at.0, at.1));
            }
        }
    }

    /// After drawing: the document the user went to, when it is another one than before.
    pub fn picked(&mut self) -> Option<TabKind> {
        let Some(Pane::Doc(t)) = self.focused() else { return None };
        if self.active == Some(t) { return None; }
        self.active = Some(t);
        Some(t)
    }

    /// The pane that has the keyboard.
    pub fn focused(&self) -> Option<Pane> {
        let (s, n) = self.state.focused_leaf()?;
        match &self.state[s][n] { Node::Leaf { tabs, active, .. } => tabs.get(active.0).copied(), _ => None }
    }

    /// The documents that can be seen: the front tab of every leaf.
    pub fn in_view(&self) -> Vec<TabKind> {
        self.state.iter_all_nodes().filter_map(|(_, n)| match n { Node::Leaf { tabs, active, .. } => tabs.get(active.0), _ => None })
            .filter_map(|p| if let Pane::Doc(t) = p { Some(*t) } else { None }).collect()
    }

    /// Changes when something was moved, split, floated or resized (not when documents open or close).
    pub fn arrangement(&self) -> String {
        let mut out = self.shape();
        for (_, n) in self.state.iter_all_nodes() { if let Node::Vertical { fraction, .. } | Node::Horizontal { fraction, .. } = n { out.push_str(&format!(" {fraction:.3}")); } }
        for s in self.state.iter_surfaces() { if let egui_dock::Surface::Window(_, w) = s { out.push_str(&format!(" {:.0?}", w.rect())); } }
        out
    }

    /// The structure alone.
    pub fn shape(&self) -> String {
        let mut out = String::new();
        for (i, s) in self.state.iter_surfaces().enumerate() {
            if !s.is_empty() { self.shape_of(SurfaceIndex(i), NodeIndex::root(), &mut out); out.push(';'); }
        }
        out
    }
    fn shape_of(&self, s: SurfaceIndex, n: NodeIndex, out: &mut String) {
        if n.0 >= self.state[s].len() { return; }
        match &self.state[s][n] {
            Node::Leaf { tabs, .. } => { out.push('['); for t in tabs { match t { Pane::Functions => out.push('F'), Pane::Side(_) | Pane::Context => if !out.ends_with('X') { out.push('X') }, Pane::Refs => out.push('R'), Pane::Console => out.push('C'), Pane::HexEd => out.push('H'), _ => if !out.ends_with('D') { out.push('D') } } } out.push(']'); }
            Node::Empty => {}
            x => {
                out.push(if x.is_horizontal() { 'h' } else { 'v' });
                out.push('(');
                self.shape_of(s, n.left(), out);
                self.shape_of(s, n.right(), out);
                out.push(')');
            }
        }
    }

    /// One at a time: `retain_tabs` would drop the main window's surface itself when it empties.
    fn take(&mut self, p: Pane) { if let Some(at) = self.state.find_tab(&p) { self.state.remove_tab(at); } }

    fn beside_all(&mut self, split: Split, old_share: f32, p: Pane) {
        let root = NodeIndex::root();
        if self.state.main_surface().is_empty() || self.state.main_surface()[root].is_empty() { self.state.push_to_first_leaf(p); return; }
        self.cut(SurfaceIndex::main(), root, split, old_share, p);
    }

    /// `old_share`: the part of the space that what is there now keeps.
    fn cut(&mut self, s: SurfaceIndex, n: NodeIndex, split: Split, old_share: f32, p: Pane) {
        // the library counts the fraction from the left / top, whichever side is new
        let f = if matches!(split, Split::Left | Split::Above) { 1.0 - old_share } else { old_share };
        let keep = self.focused();
        self.state.split((s, n), split, f.clamp(0.05, 0.95), Node::leaf(p));
        // showing a panel does not take the keyboard from the document
        if let Some((s, n, _)) = keep.and_then(|k| self.state.find_tab(&k)) { self.state.set_focused_node_and_surface((s, n)); }
    }

    fn spot(&mut self, p: Pane) -> Option<Spot> {
        let (s, n, i) = self.state.find_tab(&p)?;
        let mates = panes_under(&self.state, s, n);
        if mates.len() > 1 { let front = matches!(&self.state[s][n], Node::Leaf { active, .. } if active.0 == i.0); return Some(Spot::With { mates, front }); }
        let Some(up) = n.parent() else { return self.state.get_window_state(s).map(|w| Spot::Window(w.rect())) };
        let (fraction, across) = match &self.state[s][up] { Node::Horizontal { fraction, .. } => (*fraction, true), Node::Vertical { fraction, .. } => (*fraction, false), _ => return None };
        let first = n.is_left();
        let split = match (across, first) { (true, true) => Split::Left, (true, false) => Split::Right, (false, true) => Split::Above, (false, false) => Split::Below };
        let others = panes_under(&self.state, s, if first { up.right() } else { up.left() });
        Some(Spot::Beside { split, share: if first { fraction } else { 1.0 - fraction }, others })
    }

    /// The smallest part of the layout that holds all of `panes` that are still there (any document stands for all).
    fn around(&self, panes: &[Pane]) -> Option<(SurfaceIndex, NodeIndex)> {
        let docs = panes.iter().any(is_doc);
        let want: Vec<Pane> = panes.iter().copied().filter(|p| !is_doc(p) && self.has(*p)).collect();
        let mut best: Option<(usize, (SurfaceIndex, NodeIndex))> = None;
        for (i, s) in self.state.iter_surfaces().enumerate() {
            if s.is_empty() { continue; }
            let s = SurfaceIndex(i);
            for n in 0..self.state[s].len() {
                let has = panes_under(&self.state, s, NodeIndex(n));
                if has.is_empty() || (want.is_empty() && !docs) || !want.iter().all(|p| has.contains(p)) || (docs && !has.iter().any(is_doc)) { continue; }
                // fewest others; and all of the documents when it was beside documents that are split among themselves
                let n_docs = has.iter().filter(|p| is_doc(p)).count().min(999);
                let score = (has.len() - has.iter().filter(|p| is_doc(p)).count()) * 1000 + if docs { 999 - n_docs } else { n_docs };
                if best.is_none_or(|b| score < b.0) { best = Some((score, (s, NodeIndex(n)))); }
            }
        }
        best.map(|b| b.1)
    }

    fn show(&mut self, p: Pane, mut sh: Shares) {
        match self.spots.iter().position(|x| x.0 == p).map(|i| self.spots.remove(i).1) {
            Some(Spot::With { mates, front }) => if let Some((s, n, _)) = mates.iter().filter(|x| **x != p).find_map(|x| self.state.find_tab(x)) {
                if let Node::Leaf { tabs, active, .. } = &mut self.state[s][n] {
                    let me = mates.iter().position(|x| *x == p).unwrap_or(0);
                    // after the last of those that stood before it
                    let at = tabs.iter().rposition(|t| mates[..me].contains(t)).map_or_else(|| tabs.iter().position(|t| mates[me..].contains(t)).unwrap_or(0), |i| i + 1);
                    tabs.insert(at, p);
                    if front { active.0 = at; } else if active.0 >= at { active.0 += 1; }
                }
                return;
            },
            Some(Spot::Beside { split, share, others }) => if let Some((s, n)) = self.around(&others) { self.cut(s, n, split, 1.0 - share, p); return; },
            Some(Spot::Window(r)) => {
                let s = self.state.add_window(vec![p]);
                if let Some(w) = self.state.get_window_state_mut(s) { w.set_position(r.min).set_size(r.size()); }
                return;
            }
            None => {}
        }
        if p == Pane::Refs { sh.bottom = (sh.bottom * 1.4).min(0.45); }   // a list needs more rows than the console
        match p {
            Pane::Functions => self.beside_all(Split::Left, 1.0 - sh.left, p),
            // the side panels start as one group, the first of them in front
            Pane::Side(_) => match SideTab::ALL.iter().find_map(|t| self.state.find_tab(&Pane::Side(*t))) {
                Some((s, n, _)) => if let Node::Leaf { tabs, .. } = &mut self.state[s][n] { tabs.push(p); },
                None => self.beside_all(Split::Right, 1.0 - sh.right, p),
            },
            // the hex editor starts among the documents
            Pane::HexEd => match self.active.and_then(|t| self.state.find_tab(&Pane::Doc(t))) { Some((s, n, _)) => self.state[s][n].append_tab(p), None => self.beside_all(Split::Right, 0.5, p) },
            // the console and the references share the place below the documents
            _ if [Pane::Console, Pane::Refs].iter().any(|x| *x != p && self.has(*x)) => {
                let other = if p == Pane::Refs { Pane::Console } else { Pane::Refs };
                if let Some((s, n, _)) = self.state.find_tab(&other) { if let Node::Leaf { tabs, .. } = &mut self.state[s][n] { tabs.push(p); } }
            }
            _ => match self.around(&[Pane::Documents]) { Some((s, n)) => self.cut(s, n, Split::Below, 1.0 - sh.bottom, p), None => self.beside_all(Split::Below, 1.0 - sh.bottom, p) },
        }
    }

    /// Bring a panel to the front of the tabs it shares a place with, and give it the keyboard.
    pub fn front(&mut self, p: Pane) {
        if let Some(at) = self.state.find_tab(&p) { self.state.set_active_tab(at); self.state.set_focused_node_and_surface((at.0, at.1)); }
    }

    /// To the front of its group, without taking the keyboard from the code.
    pub fn bring(&mut self, p: Pane) {
        if let Some((s, n, i)) = self.state.find_tab(&p) { if let Node::Leaf { active, .. } = &mut self.state[s][n] { *active = i; } }
    }

    /// Two documents next to each other: in the other group of documents when there is one, else the space is split.
    pub fn place_beside(&mut self, new: TabKind, old: TabKind) {
        let (new, old) = (Pane::Doc(new), Pane::Doc(old));
        let Some(o) = self.state.find_tab(&old) else { return };
        if self.state.find_tab(&new).is_none_or(|n| (n.0, n.1) != (o.0, o.1)) { return; }   // already apart
        let other = self.state.iter_all_tabs().find(|((s, n), p)| is_doc(p) && (*s, *n) != (o.0, o.1)).map(|(_, p)| *p);
        match other { Some(x) => self.put(new, x, None), None => self.put(new, old, Some(Split::Right)) }
        self.front(new);
    }

    /// Move a pane as a drag would (tests, and the menu's entries).
    pub fn put(&mut self, p: Pane, beside: Pane, split: Option<Split>) {
        let (Some(a), Some(b)) = (self.state.find_tab(&p), self.state.find_tab(&beside)) else { return };
        if (a.0, a.1) == (b.0, b.1) && panes_under(&self.state, a.0, a.1).len() == 1 {
            // alone in its place: to that side of everything else in this window
            if let (Some(split), Some(_)) = (split, a.1.parent()) { self.state.remove_tab(a); self.cut(a.0, NodeIndex::root(), split, 0.7, p); }
            return;
        }
        let to = match split { Some(s) => egui_dock::TabInsert::Split(s), None => egui_dock::TabInsert::Append };
        self.state.move_tab(a, (b.0, b.1, to));
    }
    pub fn float(&mut self, p: Pane, r: Rect) { if let Some(at) = self.state.find_tab(&p) { self.state.detach_tab(at, r); } }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SH: Shares = Shares { left: 0.2, right: 0.25, bottom: 0.3 };
    const INFO: Pane = Pane::Side(SideTab::Info);
    const F: fn(u64) -> TabKind = TabKind::Function;

    fn sync(d: &mut Dock, tabs: &[TabKind], active: Option<TabKind>, p: [bool; 3]) { d.sync(tabs, active, shown(p[0], |_| p[1], p[2], false, false), SH) }
    fn dock(tabs: &[TabKind], panels: [bool; 3]) -> Dock {
        let mut d = Docks::default();
        d.of("m");
        let mut d = d.by_module.remove("m").unwrap();
        sync(&mut d, tabs, tabs.first().copied(), panels);
        d
    }

    #[test]
    fn the_first_layout_is_the_familiar_one() {
        let d = dock(&[TabKind::Overview], [true, true, true]);
        assert_eq!(d.shape(), "h(h([F]v([D][C]))[X]);");
        assert!(d.state.focused_leaf().is_some());
    }

    #[test]
    fn documents_follow_the_open_tabs_and_keep_their_place() {
        let mut d = dock(&[TabKind::Overview], [true, true, false]);
        let s = d.shape();
        // the only document closes in the same moment another opens
        sync(&mut d, &[F(1)], Some(F(1)), [true, true, false]);
        assert_eq!(d.shape(), s);
        sync(&mut d, &[F(1), F(2)], Some(F(2)), [true, true, false]);
        assert_eq!(d.in_view(), vec![F(2)]);
        // side by side: a new one opens where the active one is
        d.put(Pane::Doc(F(2)), Pane::Doc(F(1)), Some(Split::Right));
        sync(&mut d, &[F(1), F(2), F(3)], Some(F(3)), [true, true, false]);
        assert_eq!(d.in_view(), vec![F(1), F(3)]);
        assert_eq!(d.state.find_tab(&Pane::Doc(F(3))).map(|t| (t.0, t.1)), d.state.find_tab(&Pane::Doc(F(2))).map(|t| (t.0, t.1)));
        assert_eq!(d.picked(), None);
        let at = d.state.find_tab(&Pane::Doc(F(1))).unwrap();
        d.state.set_focused_node_and_surface((at.0, at.1));
        assert_eq!((d.picked(), d.picked()), (Some(F(1)), None));
    }

    #[test]
    fn a_hidden_panel_comes_back_to_its_place() {
        let on = [true, true, true];
        let hide = |i: usize| { let mut p = on; p[i] = false; p };
        let tabs = [F(1), F(2)];
        let arrange: [fn(&mut Dock); 5] = [
            |_| {},
            |d| d.put(Pane::Functions, INFO, None),
            |d| d.put(Pane::Functions, INFO, Some(Split::Below)),
            |d| { d.put(Pane::Console, Pane::Functions, Some(Split::Above)); d.put(Pane::Doc(F(2)), Pane::Doc(F(1)), Some(Split::Right)); }
            ,
            |d| d.float(INFO, Rect::from_min_size(egui::pos2(50., 60.), egui::vec2(300., 200.))),
        ];
        for (k, a) in arrange.iter().enumerate() {
            for i in 0..3 {
                let mut d = dock(&tabs, on);
                a(&mut d);
                let s = d.shape();
                sync(&mut d, &tabs, Some(F(1)), hide(i));
                assert_ne!(d.shape(), s);
                sync(&mut d, &tabs, Some(F(1)), on);
                let sorted = |s: String| { let mut c: Vec<char> = s.chars().collect(); if k == 1 { c.sort(); } c };   // stacked: the order in the stack may change
                assert_eq!(sorted(d.shape()), sorted(s), "arrangement {k}, panel {i}");
            }
            // all of them at once (focus mode)
            let mut d = dock(&tabs, on);
            a(&mut d);
            let n = d.state.iter_all_tabs().count();
            sync(&mut d, &tabs, Some(F(1)), [false; 3]);
            sync(&mut d, &tabs, Some(F(1)), on);
            assert_eq!(d.state.iter_all_tabs().count(), n);
            let again = d.arrangement();
            for _ in 0..5 { sync(&mut d, &tabs, Some(F(1)), [false; 3]); sync(&mut d, &tabs, Some(F(1)), on); }
            assert_eq!(d.arrangement(), again, "sizes must not drift: {k}");
        }
    }

    #[test]
    fn everything_can_float_and_the_main_window_survives() {
        let mut d = dock(&[F(1)], [true, false, false]);
        let r = Rect::from_min_size(egui::pos2(9., 9.), egui::vec2(300., 200.));
        d.float(Pane::Doc(F(1)), r);
        d.float(Pane::Functions, r);
        sync(&mut d, &[F(1), F(2)], Some(F(2)), [false, false, false]);
        sync(&mut d, &[F(2)], Some(F(2)), [true, true, true]);
        sync(&mut d, &[], None, [false; 3]);
        sync(&mut d, &[F(5)], Some(F(5)), [true, true, true]);
        assert_eq!(d.state.iter_all_tabs().count(), 9);
        assert!(d.state.iter_surfaces().next().is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn a_layout_is_saved_without_documents_and_a_bad_one_is_refused() {
        let mut d = dock(&[F(1), F(2)], [true, true, true]);
        d.put(Pane::Functions, INFO, Some(Split::Below));
        d.put(Pane::Doc(F(2)), Pane::Doc(F(1)), Some(Split::Right));
        let j = serde_json::to_string(&to_save(&d.state).unwrap()).unwrap();
        let mut all = Docks { saved: load(&j), ..Default::default() };
        assert!(all.saved.is_some());
        let n = all.of("other");
        sync(n, &[F(7)], Some(F(7)), [true, true, true]);
        assert_eq!(n.shape(), "h(v([D][C])v([X][F]));");
        for bad in ["", "{}", "[1]", &j.replace("\"Documents\"", "\"Console\""), &j.replace("\"Functions\"", "\"Console\"")] { assert!(load(bad).is_none(), "{bad}"); }
    }

    #[test]
    fn the_hex_editor_opens_among_the_documents_and_a_document_can_come_back_to_the_front() {
        let mut d = dock(&[F(1)], [true, false, false]);
        d.sync(&[F(1)], Some(F(1)), shown(true, |_| false, false, false, true), SH);
        d.front(Pane::HexEd);
        assert_eq!((d.shape().as_str(), d.focused(), d.in_view()), ("h([F][DH]);", Some(Pane::HexEd), vec![]));
        assert_eq!(d.picked(), None, "the active document stays the active one");
        d.front(Pane::Doc(F(1)));
        assert_eq!(d.in_view(), vec![F(1)]);
    }

    fn side(d: &Dock) -> Vec<SideTab> { d.state.iter_all_tabs().filter_map(|(_, p)| if let Pane::Side(t) = p { Some(*t) } else { None }).collect() }
    fn front_of(d: &Dock, p: Pane) -> Pane { let (s, n, _) = d.state.find_tab(&p).unwrap(); match &d.state[s][n] { Node::Leaf { tabs, active, .. } => tabs[active.0], _ => unreachable!() } }

    #[test]
    fn each_side_panel_moves_and_hides_by_itself() {
        let tabs = [F(1)];
        let mut d = dock(&tabs, [true, true, false]);
        assert_eq!((side(&d), front_of(&d, INFO)), (SideTab::ALL.to_vec(), INFO));
        let x = Pane::Side(SideTab::Xrefs);
        d.put(x, Pane::Doc(F(1)), Some(Split::Below));
        assert_eq!(d.shape(), "h(h([F]v([D][X]))[X]);");
        // hidden from the middle of the group and back: the same order, the same one in front
        d.front(Pane::Side(SideTab::Types));
        let before = side(&d);
        for t in [SideTab::Strings, SideTab::Types, SideTab::Info, SideTab::Xrefs] {
            d.sync(&tabs, Some(F(1)), shown(true, |x| x != t, false, false, false), SH);
            assert!(!side(&d).contains(&t));
            d.sync(&tabs, Some(F(1)), shown(true, |_| true, false, false, false), SH);
            assert_eq!((side(&d), front_of(&d, INFO)), (before.clone(), Pane::Side(SideTab::Types)), "{t:?}");
        }
        // all of them (focus mode)
        sync(&mut d, &tabs, Some(F(1)), [false; 3]);
        sync(&mut d, &tabs, Some(F(1)), [true, true, false]);
        assert_eq!((side(&d), front_of(&d, INFO), d.shape().as_str()), (before, Pane::Side(SideTab::Types), "h(h([F]v([D][X]))[X]);"));
    }

    #[test]
    fn a_layout_from_before_the_side_panels_were_separate_still_loads() {
        let mut old: State = DockState::new(vec![Pane::Documents]);
        old.main_surface_mut().split_right(NodeIndex::root(), 0.7, vec![Pane::Context, Pane::Functions]);
        for (_, n) in old.iter_all_nodes_mut() { if let Node::Leaf { rect, viewport, .. } = n { *rect = Rect::ZERO; *viewport = Rect::ZERO; } else if let Node::Horizontal { rect, .. } = n { *rect = Rect::ZERO; } }
        if let Some((s, n, _)) = old.find_tab(&Pane::Functions) { if let Node::Leaf { active, .. } = &mut old[s][n] { active.0 = 1; } }
        let mut all = Docks { saved: load(&serde_json::to_string(&old).unwrap()), ..Default::default() };
        let d = all.of("m");
        sync(d, &[F(1)], Some(F(1)), [true, true, false]);
        assert_eq!((side(d), front_of(d, INFO), d.shape().as_str()), (SideTab::ALL.to_vec(), Pane::Functions, "h([D][XF]);"));
    }
}
