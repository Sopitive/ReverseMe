//! Finding the `reverseme` executable without guessing: setting, next to us, repo build, PATH.
use std::path::{Path, PathBuf};

pub fn exe_name() -> &'static str {
    if cfg!(windows) { "reverseme.exe" } else { "reverseme" }
}

/// Every place we would look, in priority order, with a label for the UI.
pub fn candidates(configured: &str) -> Vec<(String, PathBuf)> {
    let mut v: Vec<(String, PathBuf)> = vec![];
    if !configured.trim().is_empty() {
        v.push(("Settings".into(), PathBuf::from(configured.trim())));
    }
    if let Ok(me) = std::env::current_exe() {
        if let Some(d) = me.parent() {
            v.push(("next to this program".into(), d.join(exe_name())));
            v.push(("next to this program".into(), d.join("rm")));
        }
    }
    // built from source: gui/target/<profile>/ and the engine's build/ are in the same checkout
    if let Ok(me) = std::env::current_exe() {
        for d in me.ancestors().skip(1).filter(|d| d.join("build.sh").is_file() && d.join("gui").is_dir()) {
            v.push(("repo build".into(), d.join("build").join(exe_name())));
        }
    }
    if let Some(h) = dirs::home_dir() {
        v.push(("repo build".into(), h.join("repos/reverseme/build").join(exe_name())));
    }
    if let Some(p) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&p) {
            v.push(("PATH".into(), d.join(exe_name())));
        }
    }
    v
}

/// First candidate that exists and answers `--version`.
pub fn find(configured: &str) -> Option<(PathBuf, String)> {
    for (_, c) in candidates(configured) {
        if let Some(ver) = version_of(&c) {
            return Some((c, ver));
        }
    }
    None
}

pub fn version_of(p: &Path) -> Option<String> {
    if !p.is_file() {
        return None;
    }
    let out = std::process::Command::new(p).arg("--version").output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() && s.starts_with("reverseme") {
        Some(s)
    } else {
        None
    }
}
