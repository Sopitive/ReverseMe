//! reverseme-live: the Cheat Engine-style app for running processes (docs/plans/LIVE_APP.md). A separate program from
//! reverseme-gui on purpose: running a target is not always wanted.
#![cfg_attr(windows, windows_subsystem = "windows")]
use reverseme_gui::live::{app::Live, view};

struct LiveApp {
    live: Live,
}

impl eframe::App for LiveApp {
    fn update(&mut self, ctx: &egui::Context, _f: &mut eframe::Frame) {
        let mut s = reverseme_gui::settings::Settings::default();
        s.font_size = self.live.settings.font_size;
        s.theme = if self.live.settings.theme == "dark" { reverseme_gui::settings::ThemeChoice::Dark } else { reverseme_gui::settings::ThemeChoice::Light };
        reverseme_gui::ui::theme::apply(ctx, &s);
        view::draw(ctx, &mut self.live);
    }
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.live.save_settings();
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") { println!("reverseme-live {}", env!("CARGO_PKG_VERSION")); return Ok(()); }
    if args.iter().any(|a| a == "--self-test") { std::process::exit(reverseme_gui::live::selftest::run(&args)); }
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_title("ReverseMe Live").with_inner_size([1200.0, 820.0]),
        ..Default::default()
    };
    eframe::run_native("ReverseMe Live", opts, Box::new(|cc| {
        reverseme_gui::ui::theme::install_fonts(&cc.egui_ctx);
        Ok(Box::new(LiveApp { live: Live::new() }))
    }))
}
