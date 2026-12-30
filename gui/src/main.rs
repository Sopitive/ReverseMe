//! ReverseMe GUI: a friendly front-end for the `reverseme` command line.
use reverseme_gui::{app, appicon, headless, model, rm, settings, ui, util};

use app::core::Core;
use std::sync::mpsc::{channel, Receiver};

struct GuiApp {
    core: Core,
    rx: Receiver<app::jobs::UiTask>,
    mem: ui::layout::UiMem,
    last_save: std::time::Instant,
}

impl eframe::App for GuiApp {
    fn update(&mut self, ctx: &egui::Context, _f: &mut eframe::Frame) {
        while let Ok(t) = self.rx.try_recv() {
            t(&mut self.core);
        }
        ui::layout::draw(ctx, &mut self.core, &mut self.mem);
        if self.core.settings_dirty && self.last_save.elapsed().as_secs() >= 1 {
            self.core.save_settings_now();
            self.last_save = std::time::Instant::now();
        }
        if self.core.quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if !self.core.jobs.busy().is_empty() {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.core.save_settings_now();
    }
}

fn arg(args: &[String], k: &str) -> Option<String> {
    args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned()
}

fn default_sample() -> String {
    ui::welcome::sample_path().unwrap_or_default()
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let sample = arg(&args, "--sample").unwrap_or_else(default_sample);
    if let Some(d) = arg(&args, "--scratch") {
        headless::set_scratch(std::path::PathBuf::from(d));
    }
    if args.iter().any(|a| a == "--add-to-menu") {   // Linux: Help > Add to the app menu, without a window
        std::process::exit(match appicon::add_to_menu() { Ok(()) => 0, Err(e) => { eprintln!("{e}"); 1 } });
    }
    if args.iter().any(|a| a == "--self-test") {
        let rc = headless::selftest::run(&sample, &arg(&args, "--reverseme").unwrap_or_default());
        let rc2 = headless::class_selftest::run(&sample, &arg(&args, "--reverseme").unwrap_or_default());
        let rc3 = headless::lib_selftest::run(&sample, &arg(&args, "--reverseme").unwrap_or_default());
        std::process::exit(rc | rc2 | rc3);
    }
    if let Some(dir) = arg(&args, "--class-shots") {
        std::process::exit(headless::class_shots::run(std::path::Path::new(&dir), &sample, &arg(&args, "--class").unwrap_or_default(), &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--ai-shots") {
        std::process::exit(headless::ai_shots::run(std::path::Path::new(&dir), &sample, &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--patch-shots") {
        std::process::exit(headless::patch_shots::run(std::path::Path::new(&dir), &sample, &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--triage-shots") {
        std::process::exit(headless::triage_shots::run(std::path::Path::new(&dir), &sample, &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--lib-shots") {
        // --lib-ref: type a reference build directory into the toolbar's reference field before
        // clicking "Propose names", exactly as a person would -- exercises the real --ref path
        // (not the harness's stub fallback) end to end through the GUI.
        std::process::exit(headless::lib_shots::run(std::path::Path::new(&dir), &sample, &arg(&args, "--library").unwrap_or_default(), &arg(&args, "--reverseme").unwrap_or_default(), &arg(&args, "--lib-ref").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--cg-shots") {
        let depth = arg(&args, "--depth").and_then(|d| d.parse().ok()).unwrap_or(2);
        let func = arg(&args, "--function").unwrap_or_default();
        std::process::exit(headless::cg_shots::run(std::path::Path::new(&dir), &sample, &func, depth, &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--libgroup-shots") {
        std::process::exit(headless::libgroup_shots::run(std::path::Path::new(&dir), &sample, &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(m) = arg(&args, "--perf") {
        std::process::exit(headless::perf::run(&m, &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--open-shots") {
        std::process::exit(headless::compare_shots::open_run(std::path::Path::new(&dir), &arg(&args, "--first").unwrap_or_default(), &arg(&args, "--then").unwrap_or_default(), &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--compare-shots") {
        let squat = args.iter().any(|a| a == "--squat");
        std::process::exit(headless::compare_shots::run(std::path::Path::new(&dir), &arg(&args, "--a").unwrap_or_default(), &arg(&args, "--b").unwrap_or_default(), &arg(&args, "--project").unwrap_or_default(), &arg(&args, "--annot").unwrap_or_default(), squat, &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--diff-shots") {
        let ml = arg(&args, "--modules").unwrap_or_default();
        let mods: Vec<String> = ml.split(if ml.contains('|') { '|' } else { ',' }).filter(|s| !s.is_empty()).map(String::from).collect();
        std::process::exit(headless::diff_shots::run(std::path::Path::new(&dir), &mods, &arg(&args, "--match").unwrap_or_default(), &arg(&args, "--equiv").unwrap_or_default(), &arg(&args, "--project").unwrap_or_default(), &arg(&args, "--annot").unwrap_or_default(), &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--screenshots-select") {
        std::process::exit(headless::shots2::run(std::path::Path::new(&dir), &sample, &arg(&args, "--reverseme").unwrap_or_default()));
    }
    if let Some(dir) = arg(&args, "--recomp-run-shots") {
        std::process::exit(headless::shots::recomp_run(std::path::Path::new(&dir), &sample, &arg(&args, "--compiler").unwrap_or_else(|| "clang".into()), &arg(&args, "--python").unwrap_or_default(), &arg(&args, "--reverseme").unwrap_or_default(), args.iter().any(|a| a == "--cancel")));
    }
    if let Some(dir) = arg(&args, "--screenshots") {
        std::process::exit(headless::shots::run(std::path::Path::new(&dir), &sample, &arg(&args, "--function").unwrap_or_else(|| "memcpy".into()), &arg(&args, "--reverseme").unwrap_or_default()));
    }
    let cfg_dir = args.iter().position(|a| a == "--config-dir").and_then(|i| args.get(i + 1)).map(std::path::PathBuf::from).unwrap_or_else(settings::config_dir_default);
    let opts = eframe::NativeOptions { viewport: appicon::viewport(&appicon::GUI).with_inner_size([1400.0, 860.0]), ..Default::default() };
    appicon::follow();
    eframe::run_native("ReverseMe", opts, Box::new(move |cc| {
        ui::theme::install_fonts(&cc.egui_ctx); // before the first frame: the style names the "medium" family
        let settings = settings::Settings::load(&cfg_dir);
        let (tx, rx) = channel();
        let mut core = Core::new(settings, cfg_dir, tx, cc.egui_ctx.clone());
        if let Some(p) = args.iter().skip(1).find(|a| !a.starts_with("--") && std::path::Path::new(a).is_file()) {
            core.apply(app::action::Action::OpenFile(p.clone()), &cc.egui_ctx);
        } else if core.settings.reopen_last && std::env::args().len() == 1 {
            if let Some(p) = core.settings.recent.first().cloned().filter(|p| std::path::Path::new(p).is_file()) {
                core.apply(app::action::Action::OpenFile(p), &cc.egui_ctx);
            }
        }
        Ok(Box::new(GuiApp { core, rx, mem: Default::default(), last_save: std::time::Instant::now() }))
    }))
}
