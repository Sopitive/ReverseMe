//! Several open modules at once. `Screen::Main` holds the one on screen; the others wait in
//! `Core::parked` with every bit of their state (tabs, selection, history, decompile caches, tables),
//! so switching is a pointer swap: no re-index, no re-load, no re-decompile. All modules share one
//! backend (the warm `repl` caches each binary by path, process-wide), so a module switched back to
//! answers from the same warm caches it had.
use super::core::*;
use super::slot::Slot;
use crate::model::loaders;
use crate::rm::RmError;
use std::sync::Arc;
use std::time::Instant;

impl Core {
    /// Make bar position `k` the module on screen (the bar order is stable across switches).
    pub fn switch_module(&mut self, k: usize) {
        let n = self.parked.len() + matches!(self.screen, Screen::Main(_)) as usize;
        if k >= n || (k == self.active_slot && matches!(self.screen, Screen::Main(_))) {
            return;
        }
        let cur = std::mem::replace(&mut self.screen, Screen::Welcome);
        if let Screen::Main(l) = cur {
            let at = self.active_slot.min(self.parked.len());
            self.parked.insert(at, l);
        } else {
            self.screen = cur;   // Opening / Welcome: keep it unless there is a module to show
        }
        // `parked` is now every open module in bar order
        let k = k.min(self.parked.len().saturating_sub(1));
        if self.parked.is_empty() {
            return;
        }
        let l = self.parked.remove(k);
        self.active_slot = k;
        self.settings.last_module = l.md.name.clone();
        if let Some(r) = l.current {
            self.settings.last_function = crate::util::hex(r);
        }
        self.screen = Screen::Main(l);
    }

    pub fn switch_module_by_name(&mut self, name: &str) -> bool {
        match self.open_modules().iter().position(|(n, _)| n == name) {
            Some(k) => { self.switch_module(k); true }
            None => false,
        }
    }

    /// Ctrl+Tab / Ctrl+Shift+Tab: the next / previous module in the bar, wrapping.
    pub fn cycle_module(&mut self, step: i32) {
        let n = self.open_modules().len();
        if n < 2 {
            return;
        }
        let k = (self.active_slot as i32 + step).rem_euclid(n as i32) as usize;
        self.switch_module(k);
    }

    /// Close the module on screen; the neighbour in the bar takes its place (Welcome when none is left).
    pub fn close_active_module(&mut self) {
        let closed = match std::mem::replace(&mut self.screen, Screen::Welcome) {
            Screen::Main(l) => l.md.name.clone(),
            other => { self.screen = other; return; }
        };
        if self.diff.as_ref().is_some_and(|d| d.a_mod == closed || d.b_mod == closed) {
            self.diff = None;
        }
        if !self.parked.is_empty() {
            let k = self.active_slot.min(self.parked.len() - 1);
            let l = self.parked.remove(k);
            self.active_slot = k;
            self.settings.last_module = l.md.name.clone();
            self.screen = Screen::Main(l);
        } else {
            self.active_slot = 0;
        }
        self.log.push(format!("closed {closed}"));
    }

    /// Close a module by its name (the module bar's x), active or parked.
    pub fn close_module_named(&mut self, name: &str) {
        if self.loaded().is_some_and(|l| l.md.name == name) {
            self.close_active_module();
            return;
        }
        if let Some(i) = self.parked.iter().position(|l| l.md.name == name) {
            self.parked.remove(i);
            if i < self.active_slot {
                self.active_slot -= 1;
            }
            if self.diff.as_ref().is_some_and(|d| d.a_mod == name || d.b_mod == name) {
                self.diff = None;
            }
            self.log.push(format!("closed {name}"));
        }
    }

    /// A freshly loaded module becomes the active one. A module of the same name that is already open
    /// (a reload, an import that reopens) is replaced in its own bar slot; otherwise the one on screen
    /// is parked and the new one goes at the end of the bar.
    pub fn activate_new(&mut self, l: Box<Loaded>) {
        let name = l.md.name.clone();
        if let Screen::Main(cur) = &self.screen {
            if cur.md.name == name {
                self.screen = Screen::Main(l);
                return;
            }
        }
        if let Some(i) = self.parked.iter().position(|p| p.md.name == name) {
            self.parked[i] = l;
            let has_main = matches!(self.screen, Screen::Main(_));
            let bar = if has_main && i >= self.active_slot { i + 1 } else { i };
            self.switch_module(bar);
            return;
        }
        self.switch_park_current();
        self.active_slot = self.parked.len();
        self.screen = Screen::Main(l);
    }

    /// Move the module on screen into `parked` at its bar slot (leaves the screen on Welcome).
    fn switch_park_current(&mut self) {
        if let Screen::Main(cur) = std::mem::replace(&mut self.screen, Screen::Welcome) {
            let at = self.active_slot.min(self.parked.len());
            self.parked.insert(at, cur);
        }
    }

    /// After a write that changes a decompile (a rename, a type): reload that function in the module the
    /// write was for, and bring it back on screen only when that module is the active one.
    pub fn refresh_fn_in(&mut self, module: &str, rva: u64) {
        let active = self.loaded().is_some_and(|l| l.md.name == module);
        if active {
            self.reload_fn(rva);
            self.goto(rva);
        } else if let Some(l) = self.module(module) {
            if let Some(st) = l.fns.get_mut(&rva) {
                st.decomp = Slot::Empty;
                st.decomp_key.clear();
            }
        }
    }

    /// Re-read one open module's function names from the store (after a name port / import into it)
    /// without throwing away its tabs, selection or history: the function table and the name lookup
    /// are swapped, every cached decompile of that module is dropped so the new names show.
    pub fn refresh_names(&mut self, module: &str) {
        let m = module.to_string();
        let m2 = m.clone();
        self.jobs.spawn(
            format!("Re-reading names of {m}"),
            move |be, c| loaders::load_module(be, &m2, c),
            move |core, r| match r {
                Ok(mut md) => {
                    let Some(l) = core.module(&m) else { return };
                    // keep what the first open learnt that load_module does not (library attribution, paths)
                    md.open_path = l.md.open_path.clone();
                    md.libs = l.md.libs.clone();
                    md.attribution_ready = l.md.attribution_ready;
                    for f in md.funcs.iter_mut() {
                        if let Some(o) = l.md.find(f.rva) {
                            f.lib = o.lib;
                        }
                    }
                    l.names = Arc::new(name_map(&md));
                    l.md = Arc::new(md);
                    l.list.dirty = true;
                    for st in l.fns.values_mut() {
                        st.decomp = Slot::Empty;
                        st.decomp_key.clear();
                        st.callers = Slot::Empty;
                        st.callees = Slot::Empty;
                    }
                    core.log.push(format!("names of {m} re-read from the store"));
                }
                Err(e) => core.fail(e),
            },
        );
    }

    /// Open a file. A module that is already open is switched to instead (`force` re-reads it from disk,
    /// replacing it in its bar slot). A module on screen stays usable while another one opens.
    pub fn open_path_opts(&mut self, path: String, force: bool) -> bool {
        let name = crate::util::file_name(&path);
        if !force && self.module(&name).is_some() {
            self.switch_module_by_name(&name);
            return true;
        }
        if !matches!(self.screen, Screen::Main(_)) {
            return false;   // the caller does the first-module open (with the progress screen)
        }
        let looks_like_path = path.contains('/') || path.contains('\\') || std::path::Path::new(&path).is_absolute();
        if looks_like_path && !super::open::is_module_path(&path) {
            self.fail(RmError::new("open", format!("'{}' is not a file.", path)));
            return true;
        }
        if self.jobs.be.is_none() {
            self.dialogs.locate = true;
            return true;
        }
        if self.opening_bg.is_some() {
            self.toast("Another file is still opening; try again when it is ready");
            return true;
        }
        self.settings.add_recent(&path);
        self.settings_dirty = true;
        self.opening_bg = Some((path.clone(), Instant::now()));
        let p2 = path.clone();
        self.jobs.spawn(
            format!("Opening {}", crate::util::file_name(&path)),
            move |be, c| open_job(be, &p2, c),
            move |core, r| {
                core.opening_bg = None;
                match r {
                    Ok(md) => core.finish_open(md),
                    Err(e) => core.fail(e),
                }
            },
        );
        true
    }
}

/// The work of opening one file: register, index, load the function table, apply a sibling link map.
pub fn open_job(be: &crate::rm::Backend, p2: &str, c: &crate::rm::Cancel) -> Result<crate::model::ModuleData, RmError> {
    let name = loaders::register_module(be, p2)?;
    loaders::build_index(be, &name, c)?;
    let mut md = loaders::load_module(be, &name, c)?;
    md.open_path = p2.to_string();
    // A sibling link map (same basename, .map) next to the binary names its functions. Apply it
    // automatically the first time -- i.e. while the module is still largely unnamed; once applied
    // the names live in the store, so a later open sees them named and skips the (re-)parse.
    let named = md.funcs.iter().filter(|f| f.named).count();
    if named.saturating_mul(2) < md.funcs.len() {
        if let Some(map) = super::open::sibling_with_ext(p2, "map") {
            if loaders::apply_map(be, &name, &map, c).is_ok() {
                let mut md2 = loaders::load_module(be, &name, c)?;
                md2.open_path = p2.to_string();
                return Ok(md2);
            }
        }
    }
    Ok(md)
}

/// Name -> rva for the code lexer (highlight + click-to-navigate). The decompiler prints names as C
/// identifiers, so a C++ method `c_game_variant::encode` appears as `c_game_variant__encode`; add that
/// `::`->`__` alias so those tokens still resolve. The real name wins on a collision (inserted last).
pub fn name_map(md: &crate::model::ModuleData) -> std::collections::HashMap<String, u64> {
    let mut names = std::collections::HashMap::new();
    for f in md.funcs.iter().filter(|f| f.named) {
        if f.name.contains("::") { names.entry(f.name.replace("::", "__")).or_insert(f.rva); }
    }
    for f in md.funcs.iter().filter(|f| f.named) { names.insert(f.name.clone(), f.rva); }
    names
}
