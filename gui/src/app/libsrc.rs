//! Recompile > Library source: where the source of each library inside a module comes from (published, or the user's copy),
//! and the arguments that gives `sdk match`.
use crate::app::core::Core;
use crate::rm::RmError;
use crate::settings::LibSource;
use std::collections::BTreeMap;
use std::path::Path;

/// The window's own state.
#[derive(Clone, Debug, Default)]
pub struct LibWin {
    /// The libraries of this module whose published source is fetched for a match; None while the program is looked at.
    pub fetched: Option<Vec<Fetched>>,
    /// Where the source of every library detection knows can be had.
    pub origins: std::sync::Arc<BTreeMap<String, Origin>>,
    /// The name being typed for a library that was not detected.
    pub add: String,
}

/// A library `sdk match` recognised in the module and has a recipe for.
#[derive(Clone, Debug, Default, PartialEq, serde::Deserialize)]
pub struct Fetched {
    /// The name detection gives it.
    pub lib: String,
    pub title: String,
    /// Empty: the program does not say; the releases are tried.
    pub version: String,
    /// The releases that are tried then ("1.1.1").
    pub covers: String,
}

/// Where a library's source can be had (tools/sdk/sources.json).
#[derive(Clone, Debug, Default, PartialEq, serde::Deserialize)]
#[serde(default)]
pub struct Origin {
    /// open, licensed or toolchain.
    pub kind: String,
    pub url: String,
    /// More projects detection knows under the same name.
    pub also: Vec<String>,
    /// The library files of a toolchain's own library.
    pub lib: String,
}

pub fn origins(tools: &Path) -> BTreeMap<String, Origin> {
    let v: serde_json::Value = std::fs::read_to_string(tools.join("sdk").join("sources.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    v.as_object().into_iter().flatten().filter_map(|(k, v)| Some((k.clone(), serde_json::from_value(v.clone()).ok().filter(|_| v.is_object())?))).collect()
}

/// The line under a library with no copy of the user's: (text, whether it can be matched as it is). `functions`: how many of
/// its functions detection found; 0 when the program only names it.
pub fn origin_text(f: Option<&Fetched>, o: Option<&Origin>, functions: u64) -> (String, bool) {
    if let Some(f) = f {
        let which = if !f.version.is_empty() { format!("{} {}", f.title, f.version) } else {
            format!("{}. The program does not say which {}release it is, so they are tried to find it", f.title, if f.covers.is_empty() { String::new() } else { format!("{} ", f.covers) })
        };
        return (format!("Published source, downloaded from the project's own site: {which}"), true);
    }
    if functions == 0 { return ("Only named in the program: none of its functions were found, so there is nothing to match".into(), false); }
    (match o.map(|o| (o.kind.as_str(), o)) {
        Some(("open", _)) => "Open source, but ReverseMe has no automatic download for it yet. Download the version the program uses and choose its folder:".into(),
        Some(("toolchain", o)) => format!("Comes with Visual C++ or the Windows SDK. Choose its library there to match it: {}", o.lib),
        Some(("licensed", _)) => "Commercial: its source is not public. If you have it, choose its folder".into(),
        _ => "No source known. If you have it, choose its folder".into(),
    }, false)
}

/// What is set for a library of a module. The user's copy given for another module counts here too until this one says otherwise.
pub fn source_of(all: &[LibSource], module: &str, lib: &str) -> LibSource {
    all.iter().find(|s| s.module == module && s.lib == lib).or_else(|| all.iter().rev().find(|s| s.lib == lib && !s.path.is_empty() && !s.off)).cloned()
        .map(|s| LibSource { module: module.into(), ..s })
        .unwrap_or_else(|| LibSource { module: module.into(), lib: lib.into(), ..Default::default() })
}

pub fn set_source(all: &mut Vec<LibSource>, s: LibSource) {
    all.retain(|x| x.module != s.module || x.lib != s.lib);
    all.push(s);
}

/// The names of the libraries something is set for that applies to this module.
pub fn named(all: &[LibSource], module: &str) -> Vec<String> {
    let mut v: Vec<String> = all.iter().filter(|s| s.module == module).map(|s| s.lib.clone()).collect();
    v.sort();
    v.dedup();
    v
}

/// `sdk match`'s arguments for the libraries of a module. Only what is set for this very module is used: a copy
/// remembered from another one is offered in the window, which writes it down before it starts a match.
pub fn match_args(all: &[LibSource], module: &str) -> Vec<String> {
    let mut v = vec![];
    for s in all.iter().filter(|s| s.module == module) {
        if s.off { v.extend(["--skip".into(), s.lib.clone()]); continue; }
        if s.path.trim().is_empty() { continue; }
        v.extend(["--own".into(), format!("{}={}", s.lib, s.path.trim())]);
        if !s.flags.trim().is_empty() { v.extend(["--flags".into(), format!("{}={}", s.lib, s.flags.trim())]); }
    }
    v
}

impl Core {
    pub fn open_library_sources(&mut self) {
        let tools = self.jobs.be.as_ref().and_then(|b| super::recomp_run::find_tools(&b.env.exe));
        self.dialogs.library_sources = Some(LibWin { origins: std::sync::Arc::new(tools.as_deref().map(origins).unwrap_or_default()), ..Default::default() });
        let Some((module, image, sdk)) = self.loaded().map(|l| (l.md.name.clone(), l.md.path.clone(), l.extra.sdk.runs.is_empty())) else { return };
        if sdk { self.load_sdk(); }
        self.jobs.spawn(format!("Libraries with public source in {module}"), move |be, _| {
            let mut cmd = std::process::Command::new(&be.env.exe);
            cmd.args(["sdk", "match"]).arg(&image).args(["--list", "--json"]);
            crate::rm::proc::configure(&mut cmd, &be.env);
            let out = cmd.stdin(std::process::Stdio::null()).output().map_err(|e| RmError::new("library source", e.to_string()))?;
            serde_json::from_slice::<Vec<Fetched>>(&out.stdout).map_err(|_| RmError::new("library source", String::from_utf8_lossy(&out.stderr).into_owned()))
        }, move |core, r| {
            if core.loaded().is_none_or(|l| l.md.name != module) { return; }
            let (v, e) = match r { Ok(v) => (v, None), Err(e) => (vec![], Some(e)) };
            if let Some(w) = &mut core.dialogs.library_sources { w.fetched = Some(v); }
            if let Some(e) = e { core.fail(e); }
        });
    }

    pub fn choose_library_source(&mut self, module: &str, lib: String, file: bool) {
        let mut s = source_of(&self.settings.library_sources, module, &lib);
        let mut d = rfd::FileDialog::new().set_title(if file { format!("Choose the built library (.lib) of {lib}") } else { format!("Choose the folder with your {lib} source or .lib files") });
        let at = Path::new(&s.path);
        if let Some(dir) = if at.is_dir() { Some(at) } else { at.parent().filter(|p| p.is_dir()) } { d = d.set_directory(dir); }
        let Some(p) = (if file { d.add_filter("Libraries and objects", &["lib", "obj"]).add_filter("All files", &["*"]).pick_file() } else { d.pick_folder() }) else { return };
        s.path = p.to_string_lossy().into_owned();
        s.off = false;
        set_source(&mut self.settings.library_sources, s);
        self.save_settings_now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn src(module: &str, lib: &str, path: &str, flags: &str, off: bool) -> LibSource { LibSource { module: module.into(), lib: lib.into(), path: path.into(), flags: flags.into(), off } }

    #[test]
    fn what_a_match_is_told() {
        let all = [src("a.dll", "havok", "/my/ha vok", " /O2 /DX=1 ", false), src("a.dll", "openssl", "", "", true), src("a.dll", "zlib", "", "", false), src("b.dll", "fmod", "/f.lib", "", false)];
        assert_eq!(match_args(&all, "a.dll"), ["--own", "havok=/my/ha vok", "--flags", "havok=/O2 /DX=1", "--skip", "openssl"]);
        assert_eq!(match_args(&all, "b.dll"), ["--own", "fmod=/f.lib"]);
    }

    #[test]
    fn a_copy_is_offered_to_other_modules() {
        let mut all = vec![src("a.dll", "havok", "/hk", "/O2", false)];
        assert_eq!(source_of(&all, "b.dll", "havok"), src("b.dll", "havok", "/hk", "/O2", false));
        set_source(&mut all, src("b.dll", "havok", "", "", false));
        assert_eq!(source_of(&all, "b.dll", "havok").path, "", "taking it out for this module stays");
        assert_eq!(source_of(&all, "a.dll", "havok").path, "/hk");
    }

    #[test]
    fn where_each_library_comes_from() {
        let o = origins(&Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("tools"));
        assert!(!o.contains_key("doc"), "only libraries");
        for (n, x) in &o {
            assert!(["open", "licensed", "toolchain"].contains(&x.kind.as_str()), "{n}: {x:?}");
            assert_eq!(x.kind == "open", x.kind == "open" && x.url.starts_with("https://"), "{n} has no address");
        }
        let f = Fetched { lib: "openssl".into(), title: "OpenSSL".into(), version: String::new(), covers: "1.1.1".into() };
        assert!(origin_text(Some(&f), o.get("openssl"), 0).0.contains("which 1.1.1 release"));
        assert!(origin_text(Some(&Fetched { version: "1.1.1c".into(), ..f }), None, 5).0.ends_with("OpenSSL 1.1.1c"));
        assert!(origin_text(None, o.get("boost"), 9).0.starts_with("Open source"));
        assert!(origin_text(None, o.get("boost"), 0).0.starts_with("Only named"), "nothing to download for a name");
        assert!(origin_text(None, o.get("havok"), 9).0.starts_with("Commercial"));
        assert!(origin_text(None, o.get("msvc-crt"), 9).0.contains("libcmt.lib"));
        assert!(!origin_text(None, None, 9).1);
    }
}
