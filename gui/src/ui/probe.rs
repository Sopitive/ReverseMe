//! The Probe tab: automatic input exploration / fault discovery for one function (docs/PROBE.md).
//! Pick an argument model, run many generated inputs against the function's own machine code under the
//! emulator with strict memory, and browse the distinct faults it found -- each replayable in place.
use super::theme::pal;
use super::widgets;
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::slot::Slot;
use egui::{Color32, RichText, Ui};

fn kind_color(p: &super::theme::Pal, kind: &str) -> Color32 {
    if kind.starts_with("oob") || kind.starts_with("null") || kind == "exec" || kind == "stack.smash" {
        p.bad
    } else if kind == "pointer" || kind == "foreign.write" || kind == "div0" {
        p.warn
    } else if kind == "hang" {
        p.typ
    } else {
        p.muted
    }
}

/// A short human label for a fault class ("null.read" -> "NULL read"); `region` tells a caller-buffer
/// overrun ("argN") from a wild access.
fn kind_label(kind: &str, region: &str) -> String {
    let in_buf = region.starts_with("arg");
    match kind {
        "null.read" => "NULL read".into(),
        "null.write" => "NULL write".into(),
        "oob.read" if in_buf => "buffer over-read".into(),
        "oob.write" if in_buf => "buffer overflow".into(),
        "oob.read" if region == "?" => "out-of-bounds read".into(),
        "oob.write" if region == "?" => "out-of-bounds write".into(),
        "oob.read" => "wild read".into(),
        "oob.write" => "wild write".into(),
        "pointer" => "garbage pointer".into(),
        "exec" => "bad jump".into(),
        "stack.smash" => "stack overflow".into(),
        "div0" => "divide by zero".into(),
        "hang" => "no return".into(),
        "foreign.write" => "stray write".into(),
        "fault" => "emulator stop".into(),
        k => k.to_string(),
    }
}

fn kind_help(kind: &str) -> &'static str {
    match kind {
        "oob.read" => "A read outside every buffer it was given: past the end of a caller buffer, or through a pointer to nothing.",
        "oob.write" => "A write outside every buffer it was given: past the end of a caller buffer, or through a pointer to nothing.",
        "null.read" => "A read through a NULL (or small-integer) pointer.",
        "null.write" => "A write through a NULL (or small-integer) pointer.",
        "exec" => "Control flow went to an address that is not code: a corrupted return address or function pointer.",
        "pointer" => "An access through an address no valid pointer can have (non-canonical / kernel range): garbage used as a pointer.",
        "stack.smash" => "A write over a saved return address: a stack buffer overflow.",
        "div0" => "A divide instruction divided by zero (or overflowed).",
        "hang" => "The step budget ran out before the function returned: a possible unbounded loop.",
        "foreign.write" => "A write to memory the caller did not provide (the stack above the frame, or the TEB).",
        _ => "",
    }
}

pub fn show(ui: &mut Ui, l: &mut Loaded, rva: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let name = l.md.name_of(rva);
    let st = &mut l.extra.probe;
    // keep the form pointed at the tab's function
    if st.target != rva {
        st.target = rva;
        st.report = Slot::Empty;
        st.replay.clear();
    }

    ui.horizontal(|ui| {
        ui.label(RichText::new("Probe").heading());
        ui.label(RichText::new(&name).color(p.muted));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Batch\u{2026}").on_hover_text("Probe every (filtered) function in this module").clicked() {
                acts.push(Action::OpenProbeBatch);
            }
        });
    });
    ui.label(
        RichText::new(
            "Generates many inputs and runs each against the function's own machine code under the emulator with strict \
             memory, so a read or write past a caller buffer faults. Reports the distinct faults it finds. Offline: no host \
             execution, no network.",
        )
        .color(p.muted)
        .small(),
    );
    ui.add_space(4.0);

    // ---- the form ----
    egui::Grid::new("probeform").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
        ui.label("Argument model");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.args)
                    .hint_text("rcx=buf:256,rdx=len:rcx   (empty = inferred)")
                    .desired_width(320.0),
            )
            .on_hover_text(
                "rcx/rdx/r8/r9 = int | u32 | buf:N | str:N | ptr | same:rcx | len:rcx | <number> (fixed).\n\
                 Leave empty to use dc's inferred parameter shapes.",
            );
            egui::ComboBox::from_id_salt("probepreset").selected_text("Presets").show_ui(ui, |ui| {
                for (n, v) in [
                    ("buffer + length", "rcx=buf:256,rdx=len:rcx"),
                    ("string", "rcx=str:256"),
                    ("null pointer", "rcx=0,rdx=buf:64"),
                    ("two pointers", "rcx=buf:128,rdx=buf:128"),
                    ("inferred (clear)", ""),
                ] {
                    if ui.selectable_label(false, n).clicked() {
                        st.args = v.to_string();
                    }
                }
            });
        });
        ui.end_row();

        ui.label("Cases");
        ui.add(egui::DragValue::new(&mut st.cases).speed(50).range(1..=200000))
            .on_hover_text("How many generated inputs to try (plus the fixed seed table).");
        ui.end_row();

        ui.label("Seed");
        ui.add(egui::DragValue::new(&mut st.seed).speed(1).range(0..=u64::MAX))
            .on_hover_text("The PRNG seed. The same seed + model + case count give the same run.");
        ui.end_row();

        ui.label("Follow calls");
        ui.horizontal(|ui| {
            ui.checkbox(&mut st.follow, "step into callees").on_hover_text(
                "Execute direct in-image callees under strict memory instead of stubbing them, so a fault inside a \
                 helper (an unbounded write, a read through a wild pointer) is seen. Slower per case.",
            );
            ui.add_enabled(st.follow, egui::DragValue::new(&mut st.follow_depth).speed(0.1).range(1..=8))
                .on_hover_text("How many nested call levels to follow.");
            ui.label(RichText::new("depth").color(p.muted).small());
        });
        ui.end_row();

        ui.label("Chase pointers");
        ui.horizontal(|ui| {
            ui.checkbox(&mut st.chase, "follow pointer fields").on_hover_text(
                "When the function dereferences a pointer stored inside an input buffer, point that field at a fresh                  child buffer and keep searching, so a pointer-chasing parser is explored instead of stopping at the                  first bad pointer. Reaches deeper code.",
            );
            ui.add_enabled(st.chase, egui::DragValue::new(&mut st.chase_depth).speed(0.1).range(1..=8))
                .on_hover_text("How many pointer hops to chase (field -> buffer -> field -> ...).");
            ui.label(RichText::new("hops").color(p.muted).small());
        });
        ui.end_row();
    });

    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let busy = st.report.is_loading();
        if ui.add_enabled(!busy, egui::Button::new("Run probe")).clicked() {
            // push now, not at the end: the results match below early-returns on Slot::Empty,
            // so a deferred push would be skipped on the very first run.
            acts.push(Action::RunProbe(rva));
        }
        if busy {
            ui.spinner();
            ui.label(RichText::new("exploring\u{2026}").color(p.muted));
        }
    });

    ui.separator();

    // ---- results ----
    match &st.report {
        Slot::Empty => {
            ui.label(RichText::new("No run yet. Pick an argument model and press Run.").color(p.faint));
            return;
        }
        Slot::Loading { .. } => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Running the probe\u{2026} (this re-runs the function many times)");
            });
            return;
        }
        Slot::Failed(e) => {
            ui.colored_label(p.bad, format!("Probe failed: {}", e.message));
            ui.label(RichText::new("The emulator needs libunicorn; see `reverseme help probe`.").color(p.muted).small());
            return;
        }
        Slot::Ready(_) => {}
    }
    let Slot::Ready(rep) = &st.report else { return };

    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(format!("{} cases", rep.cases)).color(p.muted));
        ui.label(RichText::new("\u{00b7}").color(p.faint));
        ui.label(RichText::new(format!("{} retained", rep.retained)).color(p.muted));
        ui.label(RichText::new("\u{00b7}").color(p.faint));
        ui.label(RichText::new(format!("{} new instructions", rep.new_insns)).color(p.muted));
        ui.label(RichText::new("\u{00b7}").color(p.faint));
        let n = rep.findings.len();
        ui.label(RichText::new(format!("{} distinct fault{}", n, if n == 1 { "" } else { "s" })).color(if n > 0 { p.warn } else { p.good }));
        if rep.unsupported > 0 {
            ui.label(RichText::new(format!("\u{00b7} {} unsupported", rep.unsupported)).color(p.faint));
        }
        ui.label(RichText::new(format!("\u{00b7} {} ms", st.elapsed_ms)).color(p.faint));
    });
    ui.add_space(4.0);

    if rep.findings.is_empty() {
        ui.label(RichText::new("No faults found. Try a different argument model, more cases, or another seed.").color(p.muted));
        return;
    }

    // collect replay intents here (can't borrow st mutably while iterating rep, which borrows st)
    let mut replays: Vec<(usize, String)> = vec![];
    let findings = rep.findings.clone();
    let replay_state: std::collections::HashMap<usize, String> = st
        .replay
        .iter()
        .filter_map(|(i, s)| match s {
            Slot::Ready(t) => Some((*i, t.clone())),
            Slot::Loading { .. } => Some((*i, "\u{2026}".to_string())),
            Slot::Failed(e) => Some((*i, format!("replay error: {}", e.message))),
            Slot::Empty => None,
        })
        .collect();

    // a clickable code location: navigation takes an RVA (the faulting instruction is highlighted in its function)
    let link = |ui: &mut Ui, text: &str, rva: u64, acts: &mut Vec<Action>| {
        let r = ui.add(egui::Label::new(RichText::new(text).color(p.func).monospace()).sense(egui::Sense::click()));
        if r.on_hover_text("open in the function view").on_hover_cursor(egui::CursorIcon::PointingHand).clicked() && rva != 0 {
            acts.push(Action::GotoAddr(rva));
        }
    };

    egui::ScrollArea::vertical().auto_shrink([false, true]).show(ui, |ui| {
        for (i, f) in findings.iter().enumerate() {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                // header: what kind, where, how often, replay
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("#{}", i + 1)).color(p.faint).monospace());
                    widgets::badge(ui, &kind_label(&f.kind, &f.region), kind_color(&p, &f.kind)).on_hover_text(kind_help(&f.kind));
                    ui.label(RichText::new("in").color(p.muted));
                    link(ui, &f.at, f.ip_rva, acts);
                    ui.label(RichText::new(format!("\u{00b7} {} hit{}", f.hits, if f.hits == 1 { "" } else { "s" })).color(p.faint).small());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Replay").on_hover_text(format!("re-run the stored case and check it still faults the same way\n{}", f.case_file)).clicked() {
                            replays.push((i, f.case_file.clone()));
                        }
                    });
                });
                // the explanation, in words
                if !f.explain.is_empty() {
                    ui.add(egui::Label::new(RichText::new(&f.explain).color(p.text)).wrap());
                }
                ui.add_space(2.0);
                egui::Grid::new(("probefacts", i)).num_columns(2).spacing([10.0, 3.0]).show(ui, |ui| {
                    if !f.insn.is_empty() {
                        ui.label(RichText::new("instruction").color(p.muted).small());
                        ui.horizontal(|ui| {
                            link(ui, &f.ip, f.ip_rva, acts);
                            ui.label(RichText::new(&f.insn).monospace().color(p.text));
                        });
                        ui.end_row();
                    }
                    if !f.chain.is_empty() {
                        ui.label(RichText::new("call path").color(p.muted).small());
                        ui.horizontal_wrapped(|ui| {
                            for (k, c) in f.chain.iter().enumerate() {
                                if k > 0 {
                                    ui.label(RichText::new("\u{203a}").color(p.faint));
                                }
                                link(ui, &c.at, c.rva, acts);
                                ui.label(RichText::new(format!("calls {}", c.to)).color(p.muted));
                            }
                            let fault_fn = f.at.split('+').next().unwrap_or("");
                            if f.chain.last().map(|c| c.to.as_str() != fault_fn).unwrap_or(false) {
                                ui.label(RichText::new("\u{203a}").color(p.faint));
                                ui.label(RichText::new(format!("continues into {}", f.at)).color(p.muted));
                            }
                        });
                        ui.end_row();
                    }
                    if !f.origin.is_empty() {
                        ui.label(RichText::new("bad value from").color(p.muted).small());
                        ui.label(RichText::new(&f.origin).color(p.warn));
                        ui.end_row();
                    }
                    let mut detail = String::new();
                    if f.shrink_before != f.shrink_after {
                        detail = format!("input shrank {} \u{2192} {} buffer bytes", f.shrink_before, f.shrink_after);
                    }
                    if let Some(k) = findings[..i].iter().position(|g| g.ip_rva == f.ip_rva && f.ip_rva != 0) {
                        if !detail.is_empty() { detail.push_str("   \u{00b7}   "); }
                        detail.push_str(&format!("same instruction as #{}, reached with a different bad value", k + 1));
                    }
                    if let Some(rt) = replay_state.get(&i) {
                        let line = rt.lines().find(|l| l.starts_with("match:") || l.contains("DIFFERS") || l.starts_with("got:")).unwrap_or(rt.trim());
                        if !detail.is_empty() { detail.push_str("   \u{00b7}   "); }
                        detail.push_str(line);
                    }
                    if !detail.is_empty() {
                        ui.label(RichText::new("notes").color(p.muted).small());
                        let col = if detail.contains("DIFFERS") { p.bad } else { p.faint };
                        ui.add(egui::Label::new(RichText::new(detail).color(col).small()).wrap());
                        ui.end_row();
                    }
                });
            });
            ui.add_space(4.0);
        }
    });

    ui.add_space(6.0);
    ui.label(RichText::new(format!("cases stored under {}", rep.out_dir)).color(p.faint).small());

    for (i, path) in replays {
        acts.push(Action::ProbeReplay(i, path));
    }
}

/// The batch Probe tab: probe every (filtered) function in the module, ranked by fault count.
pub fn show_batch(ui: &mut Ui, l: &mut Loaded, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let module = l.md.name.clone();
    let st = &mut l.extra.probe_batch;

    ui.horizontal(|ui| {
        ui.label(RichText::new("Probe \u{2014} batch").heading());
        ui.label(RichText::new(&module).color(p.muted));
    });
    ui.label(
        RichText::new(
            "Runs the probe on every function in the module (filter by name / size), following calls into helpers, and \
             ranks them by how many distinct faults each has. Click a row to open that function's Probe tab. Offline.",
        )
        .color(p.muted)
        .small(),
    );
    ui.add_space(4.0);

    let mut run = false;
    egui::Grid::new("probebatchform").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
        ui.label("Name filter");
        ui.add(egui::TextEdit::singleline(&mut st.filter).hint_text("substring of the name (empty = all)").desired_width(320.0));
        ui.end_row();
        ui.label("Size range");
        ui.horizontal(|ui| {
            ui.add(egui::DragValue::new(&mut st.min_size).speed(4).range(0..=1_000_000)).on_hover_text("min bytes (0 = no min)");
            ui.label(RichText::new("\u{2013}").color(p.muted));
            ui.add(egui::DragValue::new(&mut st.max_size).speed(4).range(0..=1_000_000)).on_hover_text("max bytes (0 = no max)");
            ui.label(RichText::new("bytes").color(p.muted).small());
        });
        ui.end_row();
        ui.label("Max functions");
        ui.add(egui::DragValue::new(&mut st.max_fns).speed(1).range(1..=100_000)).on_hover_text("cap on how many functions to probe");
        ui.end_row();
        ui.label("Cases / fn");
        ui.horizontal(|ui| {
            ui.add(egui::DragValue::new(&mut st.cases).speed(10).range(1..=200000)).on_hover_text("generated inputs per function");
            ui.label(RichText::new("follow depth").color(p.muted).small());
            ui.add(egui::DragValue::new(&mut st.follow_depth).speed(0.1).range(1..=8));
        });
        ui.end_row();
    });

    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let busy = st.report.is_loading();
        if ui.add_enabled(!busy, egui::Button::new("Run batch")).clicked() {
            run = true;
        }
        if busy {
            ui.spinner();
            ui.label(RichText::new("probing the module\u{2026} (this can take a while)").color(p.muted));
        }
    });
    ui.separator();

    match &st.report {
        Slot::Empty => { ui.label(RichText::new("No run yet. Set a filter and press Run batch.").color(p.faint)); }
        Slot::Loading { .. } => { ui.horizontal(|ui| { ui.spinner(); ui.label("Probing every matching function\u{2026}"); }); }
        Slot::Failed(e) => {
            ui.colored_label(p.bad, format!("Batch failed: {}", e.message));
            ui.label(RichText::new("The emulator needs libunicorn; see `reverseme help probe`.").color(p.muted).small());
        }
        Slot::Ready(rep) => {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("{} functions", rep.functions)).color(p.muted));
                ui.label(RichText::new("\u{00b7}").color(p.faint));
                ui.label(RichText::new(format!("{} with faults", rep.with_faults)).color(if rep.with_faults > 0 { p.warn } else { p.good }));
                ui.label(RichText::new("\u{00b7}").color(p.faint));
                ui.label(RichText::new(format!("{} faults total", rep.total_faults)).color(p.muted));
                ui.label(RichText::new(format!("\u{00b7} {} ms", st.elapsed_ms)).color(p.faint));
            });
            ui.add_space(4.0);
            let rows = rep.rows.clone();
            egui::ScrollArea::vertical().auto_shrink([false, true]).show(ui, |ui| {
                egui::Grid::new("probebatchrows").num_columns(5).striped(true).spacing([10.0, 6.0]).show(ui, |ui| {
                    for h in ["function", "size", "faults", "worst", "where"] {
                        ui.label(RichText::new(h).color(p.muted).small());
                    }
                    ui.end_row();
                    for r in &rows {
                        if r.findings == 0 && r.error.is_empty() {
                            continue;
                        }
                        let nm = ui.add(egui::Label::new(RichText::new(&r.name).color(p.func).monospace()).sense(egui::Sense::click()));
                        if nm.on_hover_text(format!("open Probe for {} ({})", r.name, r.rva)).clicked() {
                            if let Ok(rva) = u64::from_str_radix(r.rva.trim_start_matches("0x"), 16) {
                                acts.push(Action::OpenProbe(rva));
                            }
                        }
                        ui.label(RichText::new(format!("{} b", r.size)).color(p.muted));
                        if r.error.is_empty() {
                            ui.label(RichText::new(r.findings.to_string()).color(if r.findings > 0 { p.warn } else { p.muted }));
                            let tip = if r.top_explain.is_empty() { kind_help(&r.top).to_string() } else { r.top_explain.clone() };
                            widgets::badge(ui, &kind_label(&r.top, "?"), kind_color(&p, &r.top)).on_hover_text(tip);
                            ui.label(RichText::new(&r.top_at).color(p.muted).monospace().small());
                        } else {
                            ui.label(RichText::new("-").color(p.faint));
                            ui.label(RichText::new("skipped").color(p.faint));
                            ui.label(RichText::new(&r.error).color(p.faint).small());
                        }
                        ui.end_row();
                    }
                });
            });
        }
    }

    if run {
        acts.push(Action::RunProbeBatch);
    }
}
