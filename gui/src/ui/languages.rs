//! Keyboard-first file outline shared by source and runtime readers.
use crate::app::core::Core;
use egui::{Context, Key, Modifiers, ScrollArea, TextEdit, TextStyle};

pub fn show(ctx: &Context, core: &mut Core) {
    let Some(view) = core.dialogs.outline.as_mut() else {
        return;
    };
    view.poll();
    let mut close = false;
    let mut native = false;
    let mut request = None;
    let extension = std::path::Path::new(&view.path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let area = ctx.screen_rect().size();
    let modal = egui::Modal::new("language-outline".into()).show(ctx, |ui| {
        ui.set_width((area.x * 0.88).min(1000.));
        ui.horizontal_wrapped(|ui| {
            ui.heading("Language outline");
            if ui.button("Close   Esc").clicked() {
                close = true
            }
            if view.managed && ui.button("Open native view").clicked() {
                native = true
            }
        });
        ui.add(egui::Label::new(crate::util::file_name(&view.path)).truncate())
            .on_hover_text(&view.path);
        let Some(result) = &view.result else {
            ui.spinner();
            return;
        };
        match result {
            Err(e) => {
                ui.add(egui::Label::new(e).truncate()).on_hover_text(e);
            }
            Ok(r) => {
                ui.label(&r.title);
            }
        }
        if result.is_err() {
            return;
        }
        let search = ui.add(
            TextEdit::singleline(&mut view.query)
                .hint_text("Filter by name or signature")
                .desired_width(f32::INFINITY),
        );
        if std::mem::take(&mut view.focus)
            || ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::F))
        {
            search.request_focus()
        }
        if search.changed() {
            view.filter()
        }
        let busy = view.busy();
        let Some(Ok(r)) = &view.result else { return };
        let count = view.matches.len();
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("{count} of {} entries", r.rows.len()));
            if ui
                .add_enabled(count > 0, egui::Button::new("Copy matches"))
                .clicked()
            {
                ctx.copy_text(
                    view.matches
                        .iter()
                        .map(|&i| r.rows[i].as_str())
                        .collect::<Vec<_>>()
                        .join("\n"),
                );
            }
        });
        let mut scroll = search.changed() || search.gained_focus();
        if search.has_focus() {
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
                view.selected = (view.selected + 1).min(count.saturating_sub(1));
                scroll = true
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) {
                view.selected = view.selected.saturating_sub(1);
                scroll = true
            }
        }
        let height = ui
            .text_style_height(&TextStyle::Body)
            .max(ui.spacing().interact_size.y);
        let pane = (area.y * 0.47).max(height * 3.);
        let mut list = ScrollArea::vertical()
            .id_salt(("symbols", &view.path))
            .max_height(pane * 0.58)
            .auto_shrink([false, false]);
        if scroll {
            list = list.vertical_scroll_offset(
                (view.selected as f32 * (height + ui.spacing().item_spacing.y) - pane * 0.24)
                    .max(0.),
            )
        }
        list.show_rows(ui, height, count, |ui, range| {
            for index in range {
                let row = &r.rows[view.matches[index]];
                let size = egui::vec2(ui.available_width(), height);
                let response = ui
                    .allocate_ui_with_layout(
                        size,
                        egui::Layout::top_down_justified(egui::Align::Min),
                        |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                            ui.selectable_label(view.selected == index, row)
                        },
                    )
                    .inner;
                if response.on_hover_text(row).clicked() {
                    view.selected = index
                }
            }
        });
        ui.separator();
        let row = view.matches.get(view.selected).map(|&i| r.rows[i].as_str());
        let python=extension=="pyc" && r.rows.first().is_some_and(|s|s=="Magic number 3627");
        let selected=row.and_then(|line|line.split_once('(')).and_then(|(sig,_)|{
            if view.managed {sig.rsplit_once("::").map(|(_,n)|n)}
            else if extension=="class"{sig.rsplit_once('.').map(|(_,n)|n)}
            else{None}
        });
        if python || view.managed || extension=="class" {
            ui.horizontal_wrapped(|ui|{
                let submitted=if python{
                    let entry=ui.add(TextEdit::singleline(&mut view.method).desired_width(190.).hint_text("Function name"));
                    entry.lost_focus() && ctx.input(|i|i.key_pressed(Key::Enter))
                }else{false};
                let method=if python {view.method.trim()}else{selected.unwrap_or("")};
                let enabled=!busy && core.jobs.be.is_some() && !method.is_empty() &&
                    method.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_') && !method.as_bytes()[0].is_ascii_digit();
                let clicked=ui.add_enabled(enabled,egui::Button::new("Decompile"))
                    .on_disabled_hover_text("Select a named method or enter a Python function name. Requires the ReverseMe CLI.")
                    .clicked();
                if enabled && (clicked||submitted){request=Some(method.to_string());}
                if busy{ui.spinner();}
                if let Some((name,code))=&view.preview{
                    ui.label(format!("Result for {name}"));
                    if ui.button("Copy result").clicked(){ctx.copy_text(code.clone());}
                    if ui.button("Dismiss").clicked(){view.preview=None;}
                }
            });
            if let Some((name,code))=&view.preview{
                ScrollArea::vertical().id_salt(("result",name)).max_height(pane*0.42).show(ui,|ui|{
                    ui.add(TextEdit::multiline(&mut code.as_str()).font(TextStyle::Monospace).frame(false).desired_width(f32::INFINITY));
                });
                return;
            }
        }
        if row.is_none() && !view.query.is_empty() {
            ui.label("No matches");
            return;
        }
        let (start, offset) = view
            .matches
            .get(view.selected)
            .and_then(|&i| r.positions.get(i))
            .copied()
            .unwrap_or((1, 0));
        let snippet;
        let mut text = if let Some(src) = &r.source {
            ui.label(format!("Source from line {start}"));
            snippet = src[offset..]
                .lines()
                .take(32)
                .map(|l| l.chars().take(512).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n");
            snippet.as_str()
        } else {
            row.unwrap_or("No entries in this file.")
        };
        ScrollArea::vertical()
            .id_salt(("detail", &view.path, row))
            .max_height(pane * 0.42)
            .show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(&mut text)
                        .font(TextStyle::Monospace)
                        .frame(false)
                        .desired_width(f32::INFINITY),
                );
            });
    });
    if let (Some(method), Some(be)) = (request, core.jobs.be.as_ref()) {
        view.decompile(method, be.env.clone(), ctx);
    }
    if native || close || modal.should_close() {
        let path = view.path.clone();
        core.dialogs.outline = None;
        if native {
            core.crash_watch.active = None;
            core.open_path(path)
        }
    }
}
