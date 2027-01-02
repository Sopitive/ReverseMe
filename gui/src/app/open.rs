//! Opening a module: register, index, load the function table, land somewhere useful.
use super::core::*;
use super::jobs::Jobs;
use super::slot::Slot;
use crate::model::funcs::{Chips, Sort};
use crate::model::{loaders, ModuleData};
use crate::rm::Cancel;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

pub(super) fn is_module_path(path: &str) -> bool {
    let p = std::path::Path::new(path);
    p.is_file() || (p.extension().and_then(|x| x.to_str()) == Some("app") && p.join("Contents/MacOS").is_dir())
}

impl Core {
    pub fn open_path(&mut self, path: String) {
        // A bare name with no path separator (e.g. "haloreach.dll") is how the CLI's own module
        // addressing works (resolved against `.reverseme/dllpaths.txt`, found by walking up from
        // the `reverseme` binary -- see `register_module`'s job below): it may not be a file
        // relative to the GUI's own CWD even though the backend will resolve it fine. Only reject
        // synchronously, before ever asking the backend, when the string looks like an actual path
        // (has a separator, or is absolute) and that path isn't on disk -- that is still a real,
        // instant typo check. A bare name that the backend can't resolve either still fails, just
        // one job round-trip later, through the normal `Err(e) => ... core.fail(e)` below instead
        // of here (previously-reproduced bug: rejecting ALL bare names here left `self.screen`
        // stuck at `Welcome` with no job ever spawned, so a caller polling for `Screen::Main` with
        // a long timeout -- e.g. the `--lib-shots` headless harness's 900s module-open settle --
        // looked hung for minutes with zero output before it finally gave up).
        let looks_like_path = path.contains('/') || path.contains('\\') || std::path::Path::new(&path).is_absolute();
        if self.open_path_opts(path.clone(), false) {
            return;   // already open (switched to it), or opening next to the module on screen
        }
        if looks_like_path && !is_module_path(&path) {
            self.fail(crate::rm::RmError::new("open", format!("'{}' is not a file.", path)));
            return;
        }
        if self.jobs.be.is_none() {
            self.dialogs.locate = true;
            return;
        }
        self.settings.add_recent(&path);
        self.settings_dirty = true;
        self.screen = Screen::Opening { path: path.clone(), since: Instant::now(), stage: "Registering file".into() };
        let p2 = path.clone();
        self.jobs.spawn(
            format!("Opening {}", crate::util::file_name(&path)),
            move |be, c| super::modules::open_job(be, &p2, c),
            move |core, r| match r {
                Ok(md) => core.finish_open(md),
                Err(e) => {
                    if matches!(core.screen, Screen::Opening { .. }) {
                        core.screen = Screen::Welcome;
                    }
                    core.fail(e);
                }
            },
        );
    }

    /// Re-read the open module from disk, so names / types / prototypes / comments written by the
    /// command line (e.g. `import`, `names import`, `types`) show up. Lands back on the current
    /// function. This is the CLI <-> GUI sync: both share one annotation store (see store_path).
    pub fn reload_module(&mut self) {
        let (path, name, cur) = match self.loaded() {
            Some(l) => (if l.md.open_path.is_empty() { l.md.path.clone() } else { l.md.open_path.clone() }, l.md.name.clone(), l.current),
            None => return,
        };
        if path.is_empty() { return; }
        // open_path restores last_function when last_module matches, so point it at the current spot.
        self.settings.last_module = name;
        if let Some(r) = cur { self.settings.last_function = format!("0x{:X}", r); }
        self.log.push(format!("reloading {} from disk ({})", crate::util::file_name(&path), self.store_path()));
        self.open_path_opts(path, true);
    }

    pub fn finish_open(&mut self, md: ModuleData) {
        // Name -> rva for the code lexer (highlight + click-to-navigate). The decompiler prints names as C
        // identifiers, so a C++ method `c_game_variant::encode` appears as `c_game_variant__encode`; add that
        // `::`->`__` alias so those tokens still resolve. The real name wins on a collision (inserted last).
        let names = super::modules::name_map(&md);
        let name = md.name.clone();
        let md = Arc::new(md);
        let landing = pick_landing(&md);
        let l = Loaded {
            md: md.clone(),
            names: Arc::new(names),
            list: FuncListState { text: String::new(), chips: Chips::default(), sort: Sort::Address, desc: false, visible: vec![], dirty: true, scroll_to: None, last_range: 0..0, grouped: vec![], collapsed_libs: Default::default(), collapsed_ns: Default::default() },
            tabs: vec![super::tabs::TabKind::Overview],
            in_view: vec![], beside: None,
            active: 0,
            fns: HashMap::new(),
            find: Default::default(), history: Default::default(),
            current: None,
            tables: HashMap::new(),
            undo: vec![],
            redo: vec![],
            attribution: Slot::Empty,
            overview: Slot::Empty,
            extra: Default::default(),
            last_opts: Default::default(),
        };
        self.activate_new(Box::new(l));
        let last = (self.settings.last_module == name).then(|| self.settings.last_function.clone()).and_then(|s| crate::util::parse_num(&s));
        if let Some(rva) = last.or(landing) {
            self.goto(rva);
        }
        self.settings.last_module = name;
        self.start_background_loads();
    }

    pub fn start_background_loads(&mut self) {
        if let (Some(dir), Some((m, sha, at))) = (self.jobs.be.as_ref().map(|b| b.env.store_dir()), self.loaded().map(|l| (l.md.name.clone(), l.md.sha.clone(), l.md.names_at))) {
            let jobs = self.jobs.clone();
            self.names_watch.follow(&jobs, &m, dir, &sha, at);
        }
        self.load_comments();
        self.load_patches();
        self.load_numfmts();
        let Screen::Main(l) = &mut self.screen else { return };
        let (md, name) = (l.md.clone(), l.md.name.clone());
        if let Some(f) = md.funcs.iter().filter(|f| f.size >= 16).min_by_key(|f| f.size).map(|f| f.rva) {
            let n = name.clone();
            self.jobs.spawn("Getting the decompiler ready", move |be, c| crate::model::loaders::get_ready(be, &n, f, c), |_, _| {});
        }
        let c = spawn_attribution(&self.jobs, md.clone());
        l.attribution.start(c);
        let n2 = name.clone();
        let c2 = self.jobs.spawn("Overview", move |be, c| load_overview(be, &n2, c), move |core, r| {
            if let Some(l) = core.module(&name) {
                l.overview.set(r);
            }
        });
        if let Screen::Main(l) = &mut self.screen {
            l.overview.start(c2);
        }
        // The whole-program type database (struct-pointer params, `p->field_10`, imported IDA/PDB types on typed
        // pointers): built once per module in its own process, so the first decompile is not held for minutes. The
        // views show the plain C meanwhile and re-decompile with types when it is ready (DecOpts::key_for).
        let n3 = l_name_for_types(&self.screen);
        if let Some(n3) = n3 {
            if !crate::model::loaders::types_ready(&n3) {
                let n4 = n3.clone();
                self.jobs.spawn("Building type database (one time per binary)", move |be, c| crate::model::loaders::build_types(be, &n4, c), move |core, r| match r {
                    Ok(out) => {
                        crate::model::loaders::set_types_ready(&n3);
                        if let Some(l) = out.lines().find(|l| l.starts_with("// types extract")) { core.log.push(l.to_string()); }
                        core.ensure_visible();
                    }
                    // a binary the type DB does not cover (Xbox 360 PowerPC) or a cancelled build: the plain view stays
                    Err(e) => core.log.push(format!("type database not built: {}", e)),
                });
            }
        }
    }
}

fn l_name_for_types(screen: &Screen) -> Option<String> {
    match screen { Screen::Main(l) => Some(l.md.name.clone()), _ => None }
}

/// A file next to `path` with the same stem and the given extension (e.g. foo.xex -> foo.map), if it exists.
pub fn sibling_with_ext(path: &str, ext: &str) -> Option<String> {
    let p = std::path::Path::new(path);
    let sib = p.with_extension(ext);
    (sib.is_file() && sib != p).then(|| sib.to_string_lossy().into_owned())
}

fn spawn_attribution(jobs: &Jobs, md: Arc<ModuleData>) -> Cancel {
    let name = md.name.clone();
    jobs.spawn(
        "Library attribution",
        move |be, c| loaders::load_attribution(be, &md.name.clone(), &md, c),
        move |core, r| {
            let Some(l) = core.module(&name) else { return };
            match r {
                Ok(a) => {
                    let m = Arc::make_mut(&mut l.md);
                    m.libs = a.libs;
                    for f in m.funcs.iter_mut() {
                        f.lib = a.lib_of.get(&f.rva).copied().unwrap_or(0);
                    }
                    m.attribution_ready = true;
                    for (k, v) in a.members {
                        l.extra.libs.members.insert(k, Slot::Ready(Arc::new(v)));
                    }
                    l.extra.libs.dirty = true;
                    l.list.dirty = true;
                    l.attribution = Slot::Ready(a.residual);
                }
                Err(e) => l.attribution.set(Err(e)),
            }
        },
    )
}

fn load_overview(be: &crate::rm::Backend, m: &str, c: &Cancel) -> Result<Overview, crate::rm::RmError> {
    let q = |sql: &str| be.sql(m, sql, c);
    let pair = |rows: Vec<serde_json::Value>, a: &str, b: &str| -> Vec<(String, u64)> {
        rows.iter().map(|r| (crate::model::tables::cell(&r[a]), crate::util::jnum(&r[b]).unwrap_or(0))).collect()
    };
    Ok(Overview {
        entries: pair(q("SELECT name, rva FROM exports WHERE name IS NOT NULL AND name<>'' ORDER BY ordinal LIMIT 40")?, "name", "rva"),
        top_strings: pair(q("SELECT s.text AS text, s.rva AS rva FROM strings s JOIN string_refs r ON r.string_rva=s.rva WHERE s.length BETWEEN 12 AND 90 AND s.text LIKE '% %' AND lower(s.text) NOT LIKE '%abcdefg%' GROUP BY s.rva ORDER BY s.length DESC LIMIT 12")?, "text", "rva"),
        imports_by_dll: pair(q("SELECT dll, count(*) AS n FROM imports GROUP BY dll ORDER BY 2 DESC LIMIT 12")?, "dll", "n"),
    })
}

/// Entry / main / exports / biggest named function: never an empty screen.
pub fn pick_landing(md: &ModuleData) -> Option<u64> {
    let pri = ["main", "wmain", "WinMain", "wWinMain", "DllMain", "_DllMainCRTStartup", "DriverEntry", "entry", "start"];
    for p in pri {
        if let Some(f) = md.funcs.iter().find(|f| f.named && f.name == p) {
            return Some(f.rva);
        }
    }
    md.funcs.iter().filter(|f| f.named).max_by_key(|f| f.size).or_else(|| md.funcs.iter().max_by_key(|f| f.size)).map(|f| f.rva)
}
