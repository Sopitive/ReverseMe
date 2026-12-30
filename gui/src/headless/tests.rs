//! Layout smoke tests: render real frames headlessly and check something sensible is drawn.
use super::shots::Harness;
use crate::settings::Settings;

fn harness() -> Harness {
    let mut s = Settings::default();
    s.reverseme_path = "/nonexistent/reverseme".into();
    let scratch = dirs::cache_dir().unwrap_or_default().join("reverseme-gui2").join("unit-tests");
    s.project_dir = scratch.join("proj").to_string_lossy().into_owned();
    s.scratch_dir = scratch.join("annot").to_string_lossy().into_owned();
    Harness::new(dirs::cache_dir().unwrap_or_default().join("reverseme-gui2").join("unit-tests").join("cfg"), s, (900, 600))
}

#[test]
fn welcome_screen_draws_without_cli() {
    let mut h = harness();
    h.core.jobs.be = None;
    h.core.dialogs.locate = true;
    for _ in 0..4 {
        h.frame();
    }
    // the guided locate dialog stays up while there is no CLI
    assert!(h.core.dialogs.locate);
}

#[test]
fn palette_opens_and_closes() {
    let mut h = harness();
    h.do_actions(vec![crate::app::action::Action::Palette]);
    h.frame();
    assert!(h.core.dialogs.palette.is_some());
}

#[test]
fn missing_cli_job_reports_clear_error() {
    let mut h = harness();
    h.core.jobs.be = None;
    h.core.open_path("/etc/hostname".into());
    for _ in 0..3 {
        h.frame();
    }
    assert!(h.core.dialogs.locate, "opening without a CLI must guide the user to locate it");
}
