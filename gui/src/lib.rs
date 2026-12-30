//! The ReverseMe desktop apps' shared code: `reverseme-gui` (static analysis, src/main.rs) and `reverseme-live`
//! (running processes, src/bin/live.rs, docs/plans/LIVE_APP.md). Two programs on purpose: the static GUI never
//! touches a running process.
pub mod appicon;
pub mod app;
pub mod headless;
pub mod live;
pub mod model;
pub mod rm;
pub mod settings;
pub mod ui;
pub mod util;
