//! Triage tab: `reverseme triage <module> --json` as one page -- hashes (click to copy), build facts, signature,
//! what built or packed it, the entropy profile, sections, overlay, embedded files, notable imports, anomalies.
use super::theme::pal;
use super::widgets;
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::slot::Slot;
use egui::{Color32, RichText, Sense, Stroke, Ui, Vec2};
use serde_json::Value;

fn s(v: &Value) -> &str { v.as_str().unwrap_or("") }
fn n(v: &Value) -> u64 { v.as_f64().unwrap_or(0.0) as u64 }

/// 0 bits/byte = cool, 8 = hot: blue -> green -> amber -> red.
fn heat(e: f64, dark: bool) -> Color32 {
    let t = (e / 8.0).clamp(0.0, 1.0) as f32;
    let h = 0.62 - 0.62 * t;
    egui::epaint::Hsva::new(h, 0.7, if dark { 0.85 } else { 0.7 }, 1.0).into()
}

/// key / value with the value wrapping inside the card
fn kvw(ui: &mut Ui, key: &str, v: RichText) {
    let p = pal(ui.ctx());
    ui.horizontal_top(|ui| {
        ui.add_sized([86.0, 18.0], egui::Label::new(RichText::new(key).color(p.muted)));
        ui.add(egui::Label::new(v).wrap());
    });
}

pub fn show(ui: &mut Ui, l: &Loaded, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let j = match &l.extra.triage {
        Slot::Ready(j) => j,
        Slot::Loading { .. } => { ui.add_space(20.0); ui.horizontal(|ui| { ui.spinner(); ui.label("Reading the file..."); }); return; }
        Slot::Failed(e) => { ui.add_space(20.0); ui.colored_label(p.bad, format!("Triage failed: {e}")); if ui.button("Retry").clicked() { acts.push(Action::LoadTriage); } return; }
        Slot::Empty => { acts.push(Action::LoadTriage); return; }
    };
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(s(&j["module"])).size(22.0).family(super::theme::medium()).color(p.text_strong));
            ui.label(RichText::new(format!("{}  ·  {:.1} KB", s(&j["kind"]), n(&j["size"]) as f64 / 1024.0)).color(p.muted));
        });
        ui.label(RichText::new(s(&j["path"])).small().color(p.faint));
        ui.add_space(10.0);

        if matches!(s(&j["format"]), "Mach-O" | "ELF") {
            // PE signature and packer fields are unavailable for these formats.
            ui.label(format!("{} functions    {} imports    {} exports", n(&j["functions"]), n(&j["imports"]), n(&j["exports"])));
            ui.monospace(format!("Image base {}    Entry RVA {}", s(&j["image_base"]), s(&j["entry_rva"])));
            ui.separator();
            egui::Grid::new("image_sections").striped(true).show(ui, |ui| {
                for h in ["Segment", "Section", "RVA", "Size", "Flags"] { ui.strong(h); }
                ui.end_row();
                for row in j["sections"].as_array().into_iter().flatten() {
                    for key in ["segment", "name", "rva", "virtual_size", "flags"] { ui.monospace(s(&row[key])); }
                    ui.end_row();
                }
            });
            return;
        }

        // verdict chips: the few facts that decide what to do next
        ui.horizontal_wrapped(|ui| {
            let sig = &j["signature"];
            if sig["present"].as_bool() == Some(true) {
                if sig["digest_match"].as_bool() == Some(true) { widgets::badge(ui, "Signed, unchanged", p.good).on_hover_text("The Authenticode digest matches the file. The certificate chain is not checked."); }
                else { widgets::badge(ui, "Signature does not match", p.bad); }
            } else { widgets::badge(ui, "Not signed", p.muted); }
            for id in j["identified"].as_array().into_iter().flatten() {
                let t = s(id); let short = t.split("  [").next().unwrap_or(t);
                let c = if t.starts_with("probably packed") || ["UPX", "VMProtect", "Themida", "ASPack", "MPRESS", "Enigma", "PECompact", "NsPack", "Petite"].iter().any(|k| t.contains(k)) { p.warn } else { p.accent };
                widgets::badge(ui, short, c).on_hover_text(t);
            }
            let an = j["anomalies"].as_array().map(|a| a.len()).unwrap_or(0);
            if an > 0 { widgets::badge(ui, &format!("{an} anomal{}", if an == 1 { "y" } else { "ies" }), p.warn); }
        });
        ui.add_space(12.0);

        // hashes: full width so a SHA-256 never clips
        widgets::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::section(ui, "Hashes  (click to copy)");
            for (k, key) in [("MD5", "md5"), ("SHA-1", "sha1"), ("SHA-256", "sha256"), ("imphash", "imphash"), ("Rich hash", "rich_hash")] {
                let v = s(&j[key]);
                ui.horizontal(|ui| {
                    ui.add_sized([86.0, 18.0], egui::Label::new(RichText::new(k).color(p.muted)));
                    let r = ui.add(egui::Label::new(RichText::new(if v.is_empty() { "-" } else { v }).font(super::theme::mono(ui.ctx())).color(p.text)).sense(Sense::click()));
                    if !v.is_empty() && r.on_hover_text("Copy").clicked() { ui.ctx().copy_text(v.to_string()); }
                });
            }
        });
        ui.add_space(10.0);
        ui.columns(2, |c| {
            widgets::card(&p).show(&mut c[0], |ui| {
                ui.set_width(ui.available_width());
                widgets::section(ui, "Build");
                let built = if j["reproducible"].as_bool() == Some(true) { "reproducible build (timestamp is a hash)".to_string() } else { s(&j["timestamp_utc"]).to_string() };
                kvw(ui, "Linked", RichText::new(format!("{built}  ·  linker {}", s(&j["linker"]))));
                if !s(&j["pdb_path"]).is_empty() { kvw(ui, "PDB", RichText::new(s(&j["pdb_path"]))); }
                if n(&j["export_count"]) > 0 { kvw(ui, "Exports", RichText::new(format!("{} named ({})", n(&j["export_count"]), s(&j["export_name"])))); }
                let miss = s(&j["mitigations_missing"]);
                kvw(ui, "Mitigations", RichText::new(s(&j["mitigations"])));
                if !miss.is_empty() { kvw(ui, "Missing", RichText::new(miss).color(p.warn)); }
                ui.add_space(8.0);
                widgets::section(ui, "Identified");
                let ids = j["identified"].as_array().cloned().unwrap_or_default();
                if ids.is_empty() { ui.label(RichText::new("Nothing recognised.").color(p.muted)); }
                for id in &ids {
                    let t = s(id); let (what, why) = t.split_once("  [").unwrap_or((t, ""));
                    ui.add(egui::Label::new(RichText::new(what)).wrap());
                    if !why.is_empty() { ui.label(RichText::new(format!("evidence: {}", why.trim_end_matches(']'))).small().color(p.faint)); }
                }
            });
            widgets::card(&p).show(&mut c[1], |ui| {
                ui.set_width(ui.available_width());
                widgets::section(ui, "Signature");
                let sig = &j["signature"];
                if sig["present"].as_bool() != Some(true) { ui.label(RichText::new("Not signed.").color(p.muted)); }
                else if sig["parsed"].as_bool() != Some(true) { ui.label(RichText::new(format!("Present but not readable. {}", s(&sig["note"]))).color(p.warn)); }
                else {
                    kvw(ui, "Signer", RichText::new(s(&sig["signer"])));
                    kvw(ui, "Issued by", RichText::new(s(&sig["issuer"])));
                    kvw(ui, "Valid", RichText::new(s(&sig["valid"])));
                    kvw(ui, "Signed", RichText::new(if s(&sig["signing_time"]).is_empty() { "no timestamp" } else { s(&sig["signing_time"]) }));
                    if !s(&sig["program"]).is_empty() { kvw(ui, "Program", RichText::new(s(&sig["program"]))); }
                    let ok = sig["digest_match"].as_bool() == Some(true);
                    kvw(ui, "Digest", RichText::new(format!("{} {}", s(&sig["digest_alg"]), if ok { "matches the file" } else { "DOES NOT match the file" })).color(if ok { p.good } else { p.bad }));
                    ui.add(egui::Label::new(RichText::new("Integrity only: the certificate chain and trust are not checked.").small().color(p.faint)).wrap());
                }
            });
        });
        ui.add_space(12.0);

        // entropy profile: one bar per slice of the file, height and colour = bits/byte
        widgets::section(ui, &format!("Entropy  ·  {:.2} bits/byte overall", j["entropy"].as_f64().unwrap_or(0.0)));
        let prof: Vec<f64> = j["entropy_profile"].as_array().map(|a| a.iter().filter_map(|v| v.as_f64()).collect()).unwrap_or_default();
        if !prof.is_empty() {
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 64.0), Sense::hover());
            let pt = ui.painter_at(rect);
            pt.rect_filled(rect, 4.0, p.raised);
            let w = rect.width() / prof.len() as f32;
            for (i, e) in prof.iter().enumerate() {
                let h = (*e as f32 / 8.0) * (rect.height() - 4.0);
                let r = egui::Rect::from_min_max(egui::pos2(rect.left() + i as f32 * w, rect.bottom() - h), egui::pos2(rect.left() + (i + 1) as f32 * w - 1.0, rect.bottom()));
                pt.rect_filled(r, 0.0, heat(*e, p.dark));
            }
            let y72 = rect.bottom() - 7.2 / 8.0 * (rect.height() - 4.0);
            pt.hline(rect.x_range(), y72, Stroke::new(1.0_f32, p.faint));
            if let Some(pos) = resp.hover_pos() {
                let i = (((pos.x - rect.left()) / w) as usize).min(prof.len() - 1);
                let size = n(&j["size"]); let off = size * i as u64 / prof.len() as u64;
                resp.on_hover_text(format!("file offset 0x{off:X}: {:.2} bits/byte (line = 7.2, compressed / encrypted)", prof[i]));
            }
        }
        ui.add_space(10.0);

        widgets::section(ui, "Sections");
        egui::Grid::new("tri_secs").striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
            for h in ["Name", "RVA", "Virtual size", "File offset", "File size", "RWX", "Entropy", ""] { ui.label(RichText::new(h).color(p.muted)); }
            ui.end_row();
            for sec in j["sections"].as_array().into_iter().flatten() {
                let ch = n(&sec["characteristics"]);
                let rwx = format!("{}{}{}", if ch & 0x4000_0000 != 0 { 'R' } else { '-' }, if ch & 0x8000_0000 != 0 { 'W' } else { '-' }, if ch & 0x2000_0000 != 0 { 'X' } else { '-' });
                let mono = super::theme::mono(ui.ctx());
                ui.label(RichText::new(s(&sec["name"])).font(mono.clone()));
                for k in ["rva", "vsize", "file_offset", "file_size"] { ui.label(RichText::new(format!("0x{:X}", n(&sec[k]))).font(mono.clone()).color(p.addr)); }
                ui.label(RichText::new(rwx).font(mono.clone()).color(if ch & 0xA000_0000 == 0xA000_0000 { p.warn } else { p.text }));
                let e = sec["entropy"].as_f64().unwrap_or(0.0);
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::new(60.0, 10.0), Sense::hover());
                    ui.painter().rect_filled(r, 2.0, p.raised);
                    ui.painter().rect_filled(egui::Rect::from_min_size(r.min, Vec2::new(r.width() * (e as f32 / 8.0), r.height())), 2.0, heat(e, p.dark));
                    ui.label(format!("{e:.2}"));
                });
                let notes: Vec<&str> = sec["notes"].as_array().into_iter().flatten().filter_map(|v| v.as_str()).collect();
                ui.label(RichText::new(notes.join("; ")).color(p.muted));
                ui.end_row();
            }
        });
        let ov = &j["overlay"];
        if n(&ov["size"]) > 0 {
            ui.add_space(6.0);
            ui.label(format!("Overlay at 0x{:X}: {} bytes, entropy {:.2}: {}", n(&ov["offset"]), n(&ov["size"]), ov["entropy"].as_f64().unwrap_or(0.0), s(&ov["what"])));
        }
        let emb = j["embedded"].as_array().cloned().unwrap_or_default();
        if !emb.is_empty() {
            ui.add_space(10.0);
            widgets::section(ui, "Embedded files");
            for e in &emb { ui.label(format!("0x{:X}  {}  ({})", n(&e["offset"]), s(&e["what"]), s(&e["where"]))); }
        }
        let hot = j["high_entropy_regions"].as_array().cloned().unwrap_or_default();
        if !hot.is_empty() {
            ui.add_space(10.0);
            widgets::section(ui, &format!("High-entropy regions  ({})", hot.len()));
            for h in hot.iter().take(12) { ui.label(RichText::new(format!("0x{:X} - 0x{:X}  {:.2}  {}", n(&h["from"]), n(&h["to"]), h["entropy"].as_f64().unwrap_or(0.0), s(&h["where"]))).font(super::theme::mono(ui.ctx()))); }
            if hot.len() > 12 { ui.label(RichText::new(format!("... {} more", hot.len() - 12)).color(p.muted)); }
        }
        ui.add_space(10.0);
        let imp = &j["imports"];
        widgets::section(ui, &format!("Imports  ·  {} from {} DLLs", n(&imp["count"]), n(&imp["dlls"])));
        if let Some(o) = imp["notable"].as_object() {
            for (cat, apis) in o {
                let list: Vec<&str> = apis.as_array().into_iter().flatten().filter_map(|v| v.as_str()).collect();
                widgets::kv(ui, cat, RichText::new(list.join(", ")).font(super::theme::mono(ui.ctx())), 190.0);
            }
        }
        ui.add_space(10.0);
        crypto(ui, l, acts);
        ui.add_space(10.0);
        yara(ui, l, acts);
        ui.add_space(10.0);
        widgets::section(ui, "Anomalies");
        let an = j["anomalies"].as_array().cloned().unwrap_or_default();
        if an.is_empty() { ui.label(RichText::new("None found.").color(p.good)); }
        for a in &an { ui.label(RichText::new(format!("•  {}", s(a))).color(p.warn)); }
        ui.add_space(20.0);
    });
}

/// `crypto --json`: one row per finding, with the functions that hold or use it (click to open).
fn crypto(ui: &mut Ui, l: &Loaded, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    match &l.extra.crypto {
        Slot::Ready(j) => {
            let f = j["findings"].as_array().cloned().unwrap_or_default();
            widgets::section(ui, &format!("Crypto and hash constants  ({})", f.len()));
            if f.is_empty() { ui.label(RichText::new("None found.").color(p.muted)); return; }
            for x in f.iter().take(60) {
                ui.horizontal(|ui| {
                    let mono = super::theme::mono(ui.ctx());
                    cell(ui, 150.0, egui::Label::new(RichText::new(s(&x["algorithm"])).color(if x["weak"].as_bool() == Some(true) { p.muted } else { p.text_strong })).truncate());
                    cell(ui, 250.0, egui::Label::new(RichText::new(s(&x["what"])).color(p.muted)).truncate());
                    cell(ui, 130.0, egui::Label::new(RichText::new(if s(&x["va"]).is_empty() { s(&x["file_offset"]) } else { s(&x["va"]) }).font(mono).color(p.addr)));
                    let fns = x["functions"].as_array().cloned().unwrap_or_default();
                    for fx in fns.iter().take(4) {
                        let rva = u64::from_str_radix(s(&fx["rva"]).trim_start_matches("0x"), 16).unwrap_or(0);
                        if ui.link(s(&fx["name"])).clicked() { acts.push(Action::Goto(rva)); }
                    }
                    if fns.len() > 4 { ui.label(RichText::new(format!("+{} more", fns.len() - 4)).color(p.muted)); }
                    let sites = x["sites"].as_array().map(|a| a.len()).unwrap_or(0);
                    if sites > 0 { ui.label(RichText::new(format!("{sites} code site(s)")).color(p.muted)); }
                    if fns.is_empty() && sites == 0 { ui.label(RichText::new("no code reference").color(p.faint)); }
                });
            }
            ui.label(RichText::new("Tag these functions: reverseme crypto <module> --tag").small().color(p.faint));
        }
        Slot::Loading { .. } => { widgets::section(ui, "Crypto and hash constants"); ui.horizontal(|ui| { ui.spinner(); ui.label("Scanning..."); }); }
        Slot::Failed(e) => { widgets::section(ui, "Crypto and hash constants"); ui.colored_label(p.bad, e.to_string()); }
        Slot::Empty => {}
    }
}

/// a fixed-width, left-aligned cell
fn cell(ui: &mut Ui, w: f32, l: egui::Label) {
    ui.allocate_ui_with_layout(Vec2::new(w, 18.0), egui::Layout::left_to_right(egui::Align::Center), |ui| { ui.set_min_width(w); ui.add(l); });
}

/// YARA: scan with a rules file / folder, generate a strings rule; matches with their strings (VA, function).
fn yara(ui: &mut Ui, l: &Loaded, acts: &mut Vec<Action>) {
    use crate::app::yara::YaraAct;
    let p = pal(ui.ctx());
    widgets::section(ui, "YARA");
    ui.horizontal(|ui| {
        if ui.button("Scan with a rules file...").clicked() { acts.push(Action::Yara(YaraAct::Scan(false))); }
        if ui.button("Scan with a rules folder...").clicked() { acts.push(Action::Yara(YaraAct::Scan(true))); }
        if ui.button("Generate a rule from this file's strings...").clicked() { acts.push(Action::Yara(YaraAct::Gen(vec![]))); }
    });
    match &l.extra.yara_scan {
        Slot::Ready(j) => {
            let files = j["files"].as_array().cloned().unwrap_or_default();
            let m: Vec<serde_json::Value> = files.first().and_then(|f| f["matches"].as_array().cloned()).unwrap_or_default();
            ui.label(RichText::new(format!("{} rule file(s): {} rule(s) matched", n(&j["rule_files"]), m.len())).color(if m.is_empty() { p.muted } else { p.warn }));
            for r in &m {
                let tags: Vec<&str> = r["tags"].as_array().into_iter().flatten().filter_map(|t| t.as_str()).collect();
                let ns = s(&r["namespace"]);
                ui.label(RichText::new(format!("{}{}{}", if ns.is_empty() || ns == "default" { String::new() } else { format!("{ns}:") }, s(&r["rule"]), if tags.is_empty() { String::new() } else { format!("  [{}]", tags.join(" ")) })).strong());
                if let Some(d) = r["meta"]["description"].as_str() { ui.label(RichText::new(d).color(p.muted)); }
                for st in r["strings"].as_array().into_iter().flatten().take(8) {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("  {}  {}  {}", s(&st["id"]), if s(&st["va"]).is_empty() { s(&st["offset"]) } else { s(&st["va"]) }, s(&st["section"]))).font(super::theme::mono(ui.ctx())).color(p.addr));
                        let f = s(&st["function"]);
                        if !f.is_empty() {
                            if let Some(rva) = u64::from_str_radix(s(&st["va"]).trim_start_matches("0x"), 16).ok().map(|va| va.wrapping_sub(l.md.image_base)) {
                                if ui.link(f).clicked() { acts.push(Action::Goto(rva)); }
                            }
                        }
                        ui.label(RichText::new(s(&st["data"])).color(p.muted));
                    });
                }
            }
        }
        Slot::Loading { .. } => { ui.horizontal(|ui| { ui.spinner(); ui.label("Scanning..."); }); }
        Slot::Failed(e) => { ui.colored_label(p.bad, e.to_string()); }
        Slot::Empty => {}
    }
}
