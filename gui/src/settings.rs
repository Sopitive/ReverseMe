//! Persistent settings: every option is visible in the Settings window.
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThemeChoice {
    System,
    Light,
    Dark,
}

/// Which tool's keys the single-letter shortcuts follow (Settings > Keys). Only the keys that differ are remapped; the
/// rest (G go to, ; comment, Esc back, Tab C <-> disassembly, Space graph) already match IDA.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Keymap {
    /// X call graph, Shift+X xrefs, N rename, Y type
    ReverseMe,
    /// X xrefs, N rename, Y type (IDA Pro); the call graph is on Ctrl+Shift+X
    Ida,
    /// Ctrl+Shift+F references, L rename, Ctrl+L retype (Ghidra); the call graph is on Ctrl+Shift+X
    Ghidra,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreMode {
    /// Names and notes go to the project's real annotation store.
    Real,
    /// Names and notes go to a throw-away folder (safe to experiment).
    Scratch,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Bookmark {
    pub module: String,
    pub rva: u64,
    pub label: String,
}

/// Which compiler the recompile check builds with.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecompCompiler {
    /// MSVC (under wine on Linux): the only one that can be byte-exact with an MSVC-built original.
    Msvc,
    Clang,
}

/// How the Recompile tab runs a build (Recompile > Build settings).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct RecompBuild {
    pub compiler: RecompCompiler,
    /// The cl to run (a wine wrapper script, or cl.exe); empty = found automatically.
    pub msvc_cl: String,
    /// Toolset version the wine wrapper selects (14.0 = VS 2015, 14.16 = VS 2017, 14.29 = VS 2019); empty = the original's.
    pub msvc_ver: String,
    /// `msvc_ver` was written by a version where empty means automatic (older ones filled in 14.16 by themselves).
    pub msvc_ver_auto: bool,
    /// cl flags; empty = `msvcbuild`'s defaults.
    pub msvc_flags: String,
    pub clang: String,
    pub jobs: usize,
    /// Where each module's results go (<root>/<module>); empty = the app's data folder.
    pub out_root: String,
}

impl Default for RecompBuild {
    fn default() -> Self {
        let home_cl = dirs::home_dir().map(|h| h.join("tools").join("msvc"));
        let has_msvc = home_cl.as_ref().is_some_and(|d| d.join("cl.sh").is_file());
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        RecompBuild {
            compiler: if has_msvc || cfg!(windows) { RecompCompiler::Msvc } else { RecompCompiler::Clang },
            msvc_cl: String::new(),
            msvc_ver: String::new(),
            msvc_ver_auto: false,
            msvc_flags: String::new(),
            clang: "clang".into(),
            jobs: (cores / 2).clamp(2, 8),
            out_root: String::new(),
        }
    }
}

/// Where a module's recompile results live (the Recompile tab).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct RecompSrc {
    pub module: String,
    /// The decompile / emit folder (fn/, status.jsonl, src/, ...).
    pub dir: String,
    /// The byte comparison when it is not in the folder (empty: found automatically).
    pub rows: String,
    /// Behaviour results (equiv.py JSONL), optional.
    pub equiv: String,
}

/// Where the source of a library inside a module comes from, when it is not simply the published one.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct LibSource {
    pub module: String,
    /// The library's name as detection gives it (havok, openssl, ...), or the user's own.
    pub lib: String,
    /// The user's copy: a folder with source and / or .lib files, or one .lib. Empty: the published source, if there is one.
    pub path: String,
    /// cl flags for that source (empty: the usual ones are tried).
    pub flags: String,
    /// Leave this library alone.
    pub off: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Settings {
    pub library_sources: Vec<LibSource>,
    pub recompile: Vec<RecompSrc>,
    pub recompile_build: RecompBuild,
    pub reverseme_path: String,
    pub project_dir: String,
    pub store_mode: StoreMode,
    pub scratch_dir: String,
    pub theme: ThemeChoice,
    pub look: crate::ui::look::Look,
    pub font_size: f32,
    pub high_contrast: bool,
    pub call_timeout_secs: u64,
    pub recent: Vec<String>,
    pub last_module: String,
    pub last_function: String,
    pub hide_library: bool,
    pub show_left: bool,
    pub show_right: bool,
    /// Side panels switched off one by one (`show_right` is all of them).
    pub side_off: Vec<crate::ui::side::SideTab>,
    pub show_bottom: bool,
    /// The References panel; it starts hidden, the first xrefs bring it.
    #[serde(skip)]
    pub show_refs: bool,
    pub left_width: f32,
    pub right_width: f32,
    pub bottom_height: f32,
    /// The window arrangement (ui/dock.rs) as JSON; empty = the standard one.
    pub layout: String,
    pub saved_queries: Vec<(String, String)>,
    pub bookmarks: Vec<Bookmark>,
    pub welcome_seen: bool,
    pub reopen_last: bool,
    /// What Ctrl+C copies in the disassembly / C views (a `CopyKind` key; see app/copy.rs).
    pub copy_default_asm: String,
    pub copy_default_code: String,
    pub keymap: Keymap,
    /// External tools (optional; empty = the CLI's own lookup / the environment): Ghidra's install folder for
    /// `import --from ghidra`, and IDA's folder + a Python with the idapro package for `import --from ida --idalib`.
    pub ghidra_home: String,
    pub ida_dir: String,
    pub ida_python: String,
    /// File > Shared names (pool): the pool folder (empty = the store's .reverseme/pool) and the contributor name.
    pub pool_dir: String,
    pub pool_as: String,
}

impl Default for Settings {
    fn default() -> Self {
        let data = dirs::data_dir().unwrap_or_else(|| PathBuf::from("."));
        let base = data.join("reverseme-gui");
        Settings {
            reverseme_path: String::new(),
            project_dir: base.join("project").to_string_lossy().into_owned(),
            store_mode: StoreMode::Real,
            scratch_dir: base.join("scratch-annotations").to_string_lossy().into_owned(),
            theme: ThemeChoice::System,
            look: Default::default(),
            font_size: 13.0,
            high_contrast: false,
            ghidra_home: String::new(),
            ida_dir: String::new(),
            ida_python: String::new(),
            pool_dir: String::new(),
            pool_as: String::new(),
            call_timeout_secs: 300,
            recent: vec![],
            last_module: String::new(),
            last_function: String::new(),
            layout: String::new(),
            hide_library: false,
            show_left: true,
            show_right: true,
            side_off: vec![],
            show_bottom: false,
            show_refs: false,
            left_width: 300.0,
            right_width: 320.0,
            bottom_height: 200.0,
            saved_queries: vec![],
            bookmarks: vec![],
            welcome_seen: false,
            reopen_last: true,
            copy_default_asm: "text".into(),
            copy_default_code: "text".into(),
            // new installs follow IDA's keys (X = xrefs), the layout most analysts know; an existing settings.json keeps
            // whatever it saved, so nobody's keys change under them
            keymap: Keymap::Ida,
            library_sources: vec![],
            recompile: vec![],
            recompile_build: RecompBuild::default(),
        }
    }
}

pub fn config_dir_default() -> PathBuf {
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("reverseme-gui")
}

impl Settings {
    pub fn side_shown(&self, t: crate::ui::side::SideTab) -> bool { self.show_right && !self.side_off.contains(&t) }
    /// Show or hide one side panel. Turning the last one off turns the group off, and that one is what comes back.
    pub fn set_side(&mut self, t: crate::ui::side::SideTab, on: bool) {
        use crate::ui::side::SideTab;
        if on {
            if !self.show_right { self.side_off = SideTab::ALL.into_iter().filter(|x| *x != t).collect(); }
            self.side_off.retain(|x| *x != t);
            self.show_right = true;
        } else if SideTab::ALL.iter().filter(|x| self.side_shown(**x)).all(|x| *x == t) { self.show_right = false; }
        else if !self.side_off.contains(&t) { self.side_off.push(t); }
    }
    pub fn load(dir: &std::path::Path) -> Settings {
        std::fs::read(dir.join("settings.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .map(Settings::migrate)
            .unwrap_or_default()
    }
    /// Older versions wrote 14.16 into the toolset setting by themselves; now empty means the original's own.
    fn migrate(mut self) -> Settings {
        let b = &mut self.recompile_build;
        if !b.msvc_ver_auto && b.msvc_ver == "14.16" { b.msvc_ver.clear(); }
        b.msvc_ver_auto = true;
        self
    }
    pub fn save(&self, dir: &std::path::Path) -> std::io::Result<()> {
        let data = serde_json::to_vec_pretty(self).unwrap_or_default();
        crate::util::write_atomic(&dir.join("settings.json"), &data)
    }
    pub fn add_recent(&mut self, path: &str) {
        self.recent.retain(|p| p != path);
        self.recent.insert(0, path.to_string());
        self.recent.truncate(12);
    }
}
