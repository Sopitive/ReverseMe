//! Recompile > Library source: where the source of each library inside a module comes from (published, or the user's copy),
//! and the arguments that gives tools/libmatch.
use crate::app::core::Core;
use crate::settings::LibSource;
use std::path::Path;

/// The window's own state.
#[derive(Clone, Debug, Default)]
pub struct LibWin {
    /// Libraries a shipped recipe can fetch: (name detection gives it, the versions it covers, as a prefix).
    pub published: Vec<(String, String)>,
    /// The name being typed for a library that was not detected.
    pub add: String,
}

/// The recipes that can fetch a library's published source for matching.
pub fn published(tools: &Path) -> Vec<(String, String)> {
    let Ok(rd) = std::fs::read_dir(tools.join("sdk").join("recipes")) else { return vec![] };
    let mut v: Vec<_> = rd.flatten().filter_map(|e| {
        let r: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(e.path()).ok()?).ok()?;
        r["detect"].as_str()?;
        Some((r["profile"].as_str().or(r["name"].as_str())?.to_string(), r["covers"].as_str().unwrap_or("").to_string()))
    }).collect();
    v.sort();
    v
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

/// tools/libmatch's arguments for the libraries of a module. Only what is set for this very module is used: a copy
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
        self.dialogs.library_sources = Some(LibWin { published: tools.map(|t| published(&t)).unwrap_or_default(), add: String::new() });
        if self.loaded().is_some_and(|l| l.extra.sdk.runs.is_empty()) { self.load_sdk(); }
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
    fn the_shipped_recipes_say_what_they_cover() {
        let p = published(&Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("tools"));
        assert!(p.contains(&("openssl".into(), "1.0.2".into())), "{p:?}");
    }
}
