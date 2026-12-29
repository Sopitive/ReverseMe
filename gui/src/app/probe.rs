//! Driving the `probe` verb from the GUI: run fault discovery for the open function, then replay a case.
use super::core::{Core, Screen};
use super::tabs::TabKind;

impl Core {
    /// Open the Probe tab for `rva` and point the form at it.
    pub fn open_probe(&mut self, rva: u64) {
        if let Screen::Main(l) = &mut self.screen {
            if l.extra.probe.target != rva {
                l.extra.probe.target = rva;
                l.extra.probe.report = super::slot::Slot::Empty;
                l.extra.probe.replay.clear();
                l.extra.probe.args.clear();   // default: dc's inferred shapes
            }
        }
        self.open_tab(TabKind::Probe(rva));
    }

    /// Run the probe with the current form against `rva`.
    pub fn run_probe(&mut self, rva: u64) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        let args = l.extra.probe.args.clone();
        let cases = l.extra.probe.cases.max(1);
        let seed = l.extra.probe.seed;
        let follow = l.extra.probe.follow;
        let depth = l.extra.probe.follow_depth.max(1);
        let chase = l.extra.probe.chase;
        let cdepth = l.extra.probe.chase_depth.max(1);
        // a store-relative output dir (the server's cwd is the store root), unique per module + function
        let out_dir = format!(".reverseme/probe/gui/{}/{:x}", module.replace(['/', '\\'], "_"), rva);
        let t0 = std::time::Instant::now();
        let m2 = module.clone();
        let c = self.jobs.spawn(
            format!("Probe {}", l.md.name_of(rva)),
            move |be, c| crate::model::probe::run(be, &m2, rva, &args, cases, seed, follow, depth, chase, cdepth, &out_dir, c),
            move |core, r| {
                if let Some(l) = core.module(&module) {
                    l.extra.probe.elapsed_ms = t0.elapsed().as_millis();
                    l.extra.probe.replay.clear();
                    l.extra.probe.report.set(r);
                }
            },
        );
        if let Screen::Main(l) = &mut self.screen {
            l.extra.probe.report.start(c);
        }
    }

    /// Open the whole-module batch probe tab.
    pub fn open_probe_batch(&mut self) {
        self.open_tab(TabKind::ProbeBatch);
    }

    /// Run the batch probe over the current module with the batch form.
    pub fn run_probe_batch(&mut self) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        let b = &l.extra.probe_batch;
        let (filter, min_size, max_size, max_fns, cases, depth) =
            (b.filter.clone(), b.min_size, b.max_size, b.max_fns.max(1), b.cases.max(1), b.follow_depth.max(1));
        let t0 = std::time::Instant::now();
        let m2 = module.clone();
        let c = self.jobs.spawn(
            format!("Probe batch {module}"),
            move |be, c| crate::model::probe::batch(be, &m2, &filter, min_size, max_size, max_fns, cases, depth, c),
            move |core, r| {
                if let Some(l) = core.module(&module) {
                    l.extra.probe_batch.elapsed_ms = t0.elapsed().as_millis();
                    l.extra.probe_batch.report.set(r);
                }
            },
        );
        if let Screen::Main(l) = &mut self.screen {
            l.extra.probe_batch.report.start(c);
        }
    }

    /// Replay one stored finding's case (shown inline under its row).
    pub fn probe_replay(&mut self, idx: usize, case_file: String) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        let m2 = module.clone();
        let c = self.jobs.spawn(
            "Probe replay",
            move |be, c| crate::model::probe::replay(be, &m2, &case_file, c),
            move |core, r| {
                if let Some(l) = core.module(&module) {
                    l.extra.probe.replay.entry(idx).or_insert(super::slot::Slot::Empty).set(r);
                }
            },
        );
        if let Screen::Main(l) = &mut self.screen {
            l.extra.probe.replay.entry(idx).or_insert(super::slot::Slot::Empty).start(c);
        }
    }
}
