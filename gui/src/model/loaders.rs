//! Blocking loaders: each runs on a worker thread and returns plain data.
use super::funcs::{Func, ModuleData};
use crate::rm::{Backend, Cancel, RmError};
use crate::util::{file_name, jnum};
use std::collections::HashMap;

/// Tell the project about a file: one `dll=` line in the profile (never `--dll`).
///
/// `path` is a file (made absolute) or a bare module name. A bare name keeps what it already means in this
/// project; one this project does not know is looked up where the command line registered it -- the project
/// above the `reverseme` binary (`reverseme ... --dll` records names in ITS dllpaths.txt, which the GUI's own
/// project does not read) -- and recorded here. A bare name found nowhere is left for the command line to
/// resolve (REVERSEME_DLL_ROOTS); it is never written as a relative `dll=` line.
///
/// When the profile changes, the warm repl is dropped: it read the profile when it started and would answer
/// "couldn't find <module> on disk" for a module registered after that.
pub fn register_module(be: &Backend, path: &str) -> Result<String, RmError> {
    let name = file_name(path);
    let looks_like_path = path.contains('/') || path.contains('\\') || std::path::Path::new(path).is_absolute();
    let file = if looks_like_path || std::path::Path::new(path).is_file() {
        Some(std::path::absolute(path).unwrap_or_else(|_| path.into()))
    } else {
        // a bare module name: this project's meaning first, then the command line's own project
        let here = super::versions::registered_in(&be.env.root, &name);
        match here {
            Some(_) => None,
            None => cli_project(&be.env.exe).and_then(|r| super::versions::registered_in(&r, &name)).filter(|p| p.is_file()),
        }
    };
    let Some(file) = file else { return Ok(name) };
    let pf = be.env.root.join(".reverseme").join("profile");
    let old = std::fs::read_to_string(&pf).unwrap_or_default();
    if let Some(text) = profile_with(&old, &name, &file.to_string_lossy()) {
        crate::util::write_atomic(&pf, text.as_bytes()).map_err(|e| RmError::new("write profile", format!("cannot write {}: {e}", pf.display())))?;
        be.invalidate_warm();
    }
    Ok(name)
}

/// The profile text with `name` meaning `file` (its other `dll=` lines kept), or None when it already does.
pub fn profile_with(old: &str, name: &str, file: &str) -> Option<String> {
    let line = format!("dll={}", file);
    let mine: Vec<&str> = old.lines().filter(|l| l.starts_with("dll=") && file_name(&l[4..]).eq_ignore_ascii_case(name)).collect();
    if mine.len() == 1 && mine[0] == line {
        return None;
    }
    let mut lines: Vec<String> = old.lines().filter(|l| !(l.starts_with("dll=") && file_name(&l[4..]).eq_ignore_ascii_case(name))).map(|s| s.to_string()).collect();
    lines.push(line);
    let mut text = lines.join("\n");
    text.push('\n');
    Some(text)
}

/// The project the command line keeps its own registrations in: the nearest `.reverseme` above the binary.
pub fn cli_project(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let exe = crate::util::real_path(exe).unwrap_or_else(|_| exe.to_path_buf());
    exe.ancestors().skip(1).find(|d| d.join(".reverseme").is_dir()).map(|d| d.to_path_buf())
}

pub fn build_index(be: &Backend, module: &str, cancel: &Cancel) -> Result<(), RmError> {
    be.cli(&["index", module, "--quiet"], cancel).map(|_| ())
}
/// Apply a link map's symbols (`names import-map --apply`) to the module's annotation store.
pub fn apply_map(be: &Backend, module: &str, map_path: &str, cancel: &Cancel) -> Result<(), RmError> {
    be.cli(&["names", "import-map", module, map_path, "--apply"], cancel).map(|_| ())
}

const FUNC_SQL: &str = "SELECT f.rva, f.size, f.display, (f.name IS NOT NULL) AS named, COALESCE(c.n,0) AS fan_in \
FROM functions f LEFT JOIN (SELECT dst, count(*) n FROM xrefs WHERE kind IN ('call','tail') GROUP BY dst) c ON c.dst=f.rva ORDER BY f.rva";

pub fn load_module(be: &Backend, module: &str, cancel: &Cancel) -> Result<ModuleData, RmError> {
    let meta = be.sql(module, "SELECT key, value FROM meta WHERE key IN ('image_base_int','path','format','sha256')", cancel)?;
    let sha = meta.iter().find(|m| m["key"] == "sha256").and_then(|m| m["value"].as_str()).unwrap_or("").to_string();
    let names_at = crate::app::names_watch::store_size(&be.env.store_dir(), &sha);   // (before the names are read)
    let rows = be.sql(module, FUNC_SQL, cancel)?;
    let funcs: Vec<Func> = rows
        .iter()
        .filter_map(|r| {
            Some(Func {
                rva: jnum(&r["rva"])?,
                size: jnum(&r["size"]).unwrap_or(0) as u32,
                name: r["display"].as_str().unwrap_or("").to_string(),
                named: jnum(&r["named"]).unwrap_or(0) != 0,
                fan_in: jnum(&r["fan_in"]).unwrap_or(0) as u32,
                lib: 0,
            })
        })
        .collect();
    let mut md = ModuleData { name: module.to_string(), funcs, sha, names_at, ..Default::default() };
    for m in &meta {
        match m["key"].as_str() {
            Some("image_base_int") => md.image_base = m["value"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
            // These backends infer field widths during func --types and
            // do not require the PE type database extraction job.
            Some("format") if matches!(m["value"].as_str(), Some("Mach-O" | "ELF")) => set_types_ready(module),
            Some("path") => md.path = m["value"].as_str().unwrap_or("").to_string(),
            _ => {}
        }
    }
    let sec = be.sql(module, "SELECT max(rva+vsize) AS e FROM sections", cancel)?;
    md.image_size = sec.first().and_then(|r| jnum(&r["e"])).unwrap_or(0x1000_0000);
    Ok(md)
}

pub struct Attribution {
    pub libs: Vec<String>,
    pub lib_of: HashMap<u64, u8>,
    pub residual: usize,
    /// Each detected library's members with their evidence (the same `sdk members` call that attributes them).
    pub members: HashMap<String, Vec<super::libs::Member>>,
}

/// Which functions belong to embedded libraries (CRT/STL/SDKs): `sdk residual` + `sdk detect`.
pub fn load_attribution(be: &Backend, module: &str, md: &ModuleData, cancel: &Cancel) -> Result<Attribution, RmError> {
    let res = be.cli_json(&["sdk", "residual", module, "--json"], cancel)?;
    let game: std::collections::HashSet<u64> = res["functions_list"].as_array().map(|a| a.iter().filter_map(|f| jnum(&f["rva"])).collect()).unwrap_or_default();
    let mut libs = vec!["library".to_string()];
    let mut lib_of: HashMap<u64, u8> = HashMap::new();
    let mut members: HashMap<String, Vec<super::libs::Member>> = HashMap::new();
    for f in &md.funcs {
        if !game.contains(&f.rva) {
            lib_of.insert(f.rva, 1);
        }
    }
    if let Ok(det) = be.cli_json(&["sdk", "detect", module, "--json"], cancel) {
        for s in det["sdks"].as_array().cloned().unwrap_or_default() {
            let Some(name) = s["sdk"].as_str() else { continue };
            let Ok(mem) = be.cli_json(&["sdk", "members", module, name, "--json"], cancel) else { continue };
            if libs.len() >= 200 {
                break;
            }
            libs.push(name.to_string());
            members.insert(name.to_string(), super::libs::Member::parse_all(&mem));
            let idx = libs.len() as u8;
            for f in mem["functions"].as_array().cloned().unwrap_or_default() {
                if let Some(r) = jnum(&f["rva"]) {
                    lib_of.insert(r, idx);
                }
            }
        }
    }
    Ok(Attribution { libs, lib_of, residual: game.len(), members })
}

#[derive(Clone, Debug)]
pub struct DecOpts {
    pub stage: &'static str,
    pub assumptions: String,
    /// The whole-program type DB (struct-pointer params, typed locals, `p->field_10`): ON by default -- it is the
    /// recovered information the plain view leaves out (the DB is built once per module and cached).
    pub types: bool,
    pub collapse_inlines: bool,
    pub gs_cookie: bool, // keep the MSVC /GS stack-cookie set-up + __security_check_cookie check visible
    pub devirt: u8, // 0 off, 1 local, 2 cha
}

impl Default for DecOpts {
    fn default() -> Self { DecOpts { stage: "", assumptions: String::new(), types: true, collapse_inlines: false, gs_cookie: false, devirt: 1 } }   // devirt 1 = local, the CLI's own default (there is no `off`)
}

impl DecOpts {
    pub fn key(&self) -> String {
        format!("{}:{}:{}{}{}{}", self.stage, self.assumptions, self.types as u8, self.collapse_inlines as u8, self.gs_cookie as u8, self.devirt)
    }
    /// The key of what a decompile of `module` asks for NOW: Types counts only once that module's type database is
    /// built, so the views re-decompile with the recovered types the moment the background build finishes.
    pub fn key_for(&self, module: &str) -> String {
        format!("{}{}", self.key(), if self.types && types_ready(module) { "T" } else { "" })
    }
}

/// Modules whose type database (`types <m> extract`: the per-function fact cache) is built. Until then a decompile
/// leaves `--types` off: the first `--types` request would build it inline and hold the backend for minutes on a
/// large binary. app/open.rs starts the build in the background when a module opens.
static TYPES_READY: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = std::sync::OnceLock::new();
pub fn types_ready(module: &str) -> bool {
    TYPES_READY.get_or_init(Default::default).lock().map(|s| s.contains(module)).unwrap_or(false)
}
pub fn set_types_ready(module: &str) {
    if let Ok(mut s) = TYPES_READY.get_or_init(Default::default).lock() { s.insert(module.to_string()); }
}

/// Build (or load) the type database's fact cache in its own process: instant when it is already cached.
pub fn build_types(be: &Backend, module: &str, cancel: &Cancel) -> Result<String, RmError> {
    be.cli_long(&["types", module, "extract"], cancel, 3600)
}

pub fn decompile(be: &Backend, module: &str, rva: u64, o: &DecOpts, cancel: &Cancel) -> Result<String, RmError> {
    let target = crate::util::hex(rva);
    let mut a: Vec<&str> = vec![module, &target];
    if o.types && types_ready(module) {
        a.push("--types");
    }
    if o.collapse_inlines {
        a.push("--collapse-inlines");
    }
    if o.gs_cookie {
        a.push("--gs-cookie");
    }
    match o.devirt {
        1 => a.push("--devirt=local"),
        2 => a.push("--devirt=cha"),
        _ => {}
    }
    hot_func(be, &a, cancel)
}

/// A `func ...` request through the warm repl (instant once loaded), falling back to the paged MCP path if
/// the warm process can't answer. The hot per-function views go through here so clicking around a big
/// binary doesn't re-pay the per-process load each time.
fn hot_func(be: &Backend, args: &[&str], cancel: &Cancel) -> Result<String, RmError> {
    be.warm_text("func", args, cancel).or_else(|_| be.run_full_text_prio("func", args, cancel))
}

/// `func --raw --json`: every instruction with its bytes and encoding facts (a direct call: no output paging).
pub fn insns(be: &Backend, module: &str, rva: u64, cancel: &Cancel) -> Result<std::sync::Arc<super::insnjson::InsnTable>, RmError> {
    let target = crate::util::hex(rva);
    let t = hot_func(be, &[module, &target, "--raw", "--json"], cancel)?;
    super::insnjson::parse(&t).map(std::sync::Arc::new).map_err(|e| RmError::new("func --raw --json", e).with_detail(t.chars().take(1500).collect::<String>()))
}

/// `{"preview":N}` on a line of its own before the rest: a first version.
fn split_preview(text: &str) -> (bool, &str) {
    match text.split_once('\n') { Some((l, rest)) if l.starts_with("{\"preview\":") => (true, rest), _ => (false, text) }
}

/// The decompiled C with its line map: `func --linemap`. Falls back to plain C (no map) when the command line cannot say.
/// `first`: a first version will do when the functions below this one are not analysed yet (the third value says so); the complete
/// one is then asked for with `first` off, which runs in a process of its own and leaves the warm engine free for other functions.
pub fn decompile_mapped(be: &Backend, module: &str, rva: u64, o: &DecOpts, image_base: u64, first: bool, cancel: &Cancel) -> Result<(String, Option<super::linemap::LineMap>, bool), RmError> {
    let target = crate::util::hex(rva);
    let mut a: Vec<&str> = vec![module, &target, "--linemap"];
    if o.types && types_ready(module) {
        a.push("--types");
    }
    if o.collapse_inlines {
        a.push("--collapse-inlines");
    }
    if o.gs_cookie {
        a.push("--gs-cookie");
    }
    match o.devirt {
        1 => a.push("--devirt=local"),
        2 => a.push("--devirt=cha"),
        _ => {}
    }
    let stage = format!("--ir={}", o.stage);
    let assume = format!("--assume={}", o.assumptions);
    if !o.stage.is_empty() { a.push(&stage); }
    if !o.assumptions.is_empty() { a.push(&assume); }
    if !o.stage.is_empty() || !o.assumptions.is_empty() {
        // Never fall back to ordinary C under an active assumption or IR label.
        let text = hot_func(be, &a, cancel)?;
        let lm = super::linemap::parse(&text, image_base)
            .map_err(|e| RmError::new("func inspection", e))?;
        return Ok((lm.text(), Some(lm), false));
    }
    // --linemap prints JSON Lines (one complete record per line), so paging at
    // line boundaries and concatenating the pages back together (run_full_text)
    // reproduces the exact unpaged byte stream -- no record ever splits across
    // a page boundary. Large functions need this: one real function here needed
    // 14 pages (6,894 lines) past the single-call ~5000-line/120KB cap.
    let text = if first {
        let quick: Vec<&str> = a.iter().copied().chain(["--quick"]).collect();
        be.warm_text("func", &quick, cancel).or_else(|_| be.cli_long(&[&["func"], &quick[..]].concat(), cancel, 900))
    } else {
        be.cli_long(&[&["func"], &a[..]].concat(), cancel, 900)
    };
    if let Ok(text) = text {
        let (preview, body) = split_preview(&text);
        if let Ok(lm) = super::linemap::parse(body, image_base) {
            return Ok((lm.text(), Some(lm), preview));
        }
    }
    decompile(be, module, rva, o, cancel).map(|t| (t, None, false))
}

/// Have the running engine read the file now, so that the first function someone opens does not wait for it.
pub fn get_ready(be: &Backend, module: &str, rva: u64, cancel: &Cancel) -> Result<(), RmError> {
    be.warm_text("func", &[module, &crate::util::hex(rva), "--linemap", "--devirt=local", "--quick"], cancel).map(|_| ())
}

pub fn disassemble(be: &Backend, module: &str, rva: u64, cancel: &Cancel) -> Result<String, RmError> {
    let target = crate::util::hex(rva);
    hot_func(be, &[module, &target, "--raw"], cancel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_lines() {
        let old = "dll=/a/x.dll\ndll=/b/y.dll\n";
        assert_eq!(profile_with(old, "x.dll", "/a/x.dll"), None); // already means it: no write (no warm restart)
        assert_eq!(profile_with(old, "X.DLL", "/c/x.dll").as_deref(), Some("dll=/b/y.dll\ndll=/c/x.dll\n"));
        assert_eq!(profile_with(old, "z.dll", "/m/Halo The Master Chief Collection/z.dll").as_deref(), Some("dll=/a/x.dll\ndll=/b/y.dll\ndll=/m/Halo The Master Chief Collection/z.dll\n"));
        assert_eq!(profile_with("", "z.dll", "/z.dll").as_deref(), Some("dll=/z.dll\n"));
    }

    #[test]
    fn cli_project_is_found_above_the_binary() {
        let d = std::env::temp_dir().join(format!("rmgui-cliproj-{}", std::process::id()));
        std::fs::create_dir_all(d.join(".reverseme")).unwrap();
        std::fs::create_dir_all(d.join("build")).unwrap();
        std::fs::write(d.join("build/reverseme"), b"").unwrap();
        std::fs::write(d.join(".reverseme/dllpaths.txt"), "m.dll\t/somewhere/with space/m.dll\n").unwrap();
        let root = cli_project(&d.join("build/reverseme")).unwrap();
        assert_eq!(std::fs::canonicalize(&root).unwrap(), std::fs::canonicalize(&d).unwrap());
        assert_eq!(crate::model::versions::registered_in(&root, "M.dll"), Some("/somewhere/with space/m.dll".into()));
        std::fs::remove_dir_all(&d).ok();
    }
}
