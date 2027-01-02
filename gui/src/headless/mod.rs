//! Windowless runs: software-rendered screenshots and the `--self-test` suite.
#[cfg(test)]
pub mod fixture;
pub mod selftest2;
pub mod selftest_nearby;
pub mod selftest_pool;
pub mod selftest_types;
pub mod selftest_comments;
pub mod selftest_names;
pub mod shots2;
pub mod input;
pub mod class_selftest;
pub mod cg_shots;
pub mod compare_shots;
pub mod diff_shots;
pub mod class_shots;
pub mod lib_selftest;
pub mod lib_shots;
pub mod triage_shots;
pub mod patch_shots;
pub mod ai_shots;
pub mod libgroup_shots;
pub mod perf;
pub mod soft;
pub mod selftest;
pub mod shots;

#[cfg(test)]
mod class_tests;
#[cfg(test)]
mod lib_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_select;
#[cfg(test)]
mod tests_hexed;
#[cfg(test)]
mod tests_dock;
#[cfg(test)]
mod tests_view;
#[cfg(test)]
mod tests_nearby;

/// Folder for the self-test / screenshot scratch state (`--scratch DIR`, default ~/.cache/reverseme-gui).
static SCRATCH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

pub fn set_scratch(p: std::path::PathBuf) {
    let _ = SCRATCH.set(p);
}

pub fn scratch_base() -> std::path::PathBuf {
    SCRATCH.get().cloned().unwrap_or_else(|| dirs::cache_dir().unwrap_or_default().join("reverseme-gui"))
}
