//! The icons of the two programs, and their entries in the Linux app menu.
//!
//! X11 and Windows take the icon from the window. Wayland has no such thing: the desktop looks for a .desktop file named
//! like the window's app id, so without one the taskbar shows a blank. `add_to_menu` writes it, when asked.

pub struct App { pub id: &'static str, pub name: &'static str, about: &'static str, png: &'static [u8], svg: &'static str }

pub const GUI: App = App { id: "reverseme-gui", name: "ReverseMe", about: "Read compiled programs as C", png: include_bytes!("../assets/icons/reverseme-gui.png"), svg: include_str!("../assets/icons/reverseme-gui.svg") };
pub const LIVE: App = App { id: "reverseme-live", name: "ReverseMe Live", about: "Look into running programs", png: include_bytes!("../assets/icons/reverseme-live.png"), svg: include_str!("../assets/icons/reverseme-live.svg") };

impl App {
    pub fn image(&self) -> Option<egui::ColorImage> {
        let i = eframe::icon_data::from_png_bytes(self.png).ok()?;
        Some(egui::ColorImage::from_rgba_unmultiplied([i.width as usize, i.height as usize], &i.rgba))
    }
}

pub fn viewport(app: &App) -> egui::ViewportBuilder {
    let v = egui::ViewportBuilder::default().with_title(app.name).with_app_id(app.id);
    match eframe::icon_data::from_png_bytes(app.png) { Ok(i) => v.with_icon(i), Err(_) => v }
}

#[cfg(target_os = "linux")]
mod menu {
    use super::*;
    use std::path::{Path, PathBuf};

    fn entry_path(data: &Path, app: &App) -> PathBuf { data.join("applications").join(format!("{}.desktop", app.id)) }

    /// A path as an argument of an Exec line.
    fn quoted(p: &Path) -> String {
        let mut s = String::from("\"");
        for c in p.to_string_lossy().chars() {
            match c { '"' | '`' | '$' => { s.push_str("\\\\"); s.push(c); } '\\' => s.push_str("\\\\\\\\"), '%' => s.push_str("%%"), c => s.push(c) }
        }
        s + "\""
    }

    fn write(data: &Path, app: &App, exe: &Path) -> std::io::Result<()> {
        let icon = data.join("icons/hicolor");
        for (dir, name, bytes) in [("scalable/apps", format!("{}.svg", app.id), app.svg.as_bytes()), ("256x256/apps", format!("{}.png", app.id), app.png)] {
            std::fs::create_dir_all(icon.join(dir))?;
            crate::util::write_atomic(&icon.join(dir).join(name), bytes)?;
        }
        // by path, not by name: a desktop that has looked for the name before goes on believing there is no such icon
        let picture = icon.join("256x256/apps").join(format!("{}.png", app.id));
        let f = entry_path(data, app);
        std::fs::create_dir_all(f.parent().unwrap_or(data))?;
        let files = if app.id == GUI.id { " %f" } else { "" };
        crate::util::write_atomic(&f, format!("[Desktop Entry]\nType=Application\nName={}\nComment={}\nExec={}{files}\nIcon={}\nTerminal=false\nCategories=Development;Debugger;\nStartupWMClass={}\nX-ReverseMe-Program={}\n",
            app.name, app.about, quoted(exe), picture.to_string_lossy().replace('\\', "\\\\"), app.id, exe.to_string_lossy().replace('\\', "\\\\")).as_bytes())
    }

    fn data_dir() -> Option<PathBuf> { dirs::data_dir() }
    pub fn in_menu() -> bool {
        let name = format!("applications/{}.desktop", GUI.id);
        data_dir().is_some_and(|d| d.join(&name).is_file()) || ["/usr/share", "/usr/local/share"].iter().any(|d| Path::new(d).join(&name).is_file())
    }
    /// Both programs that are in this folder.
    pub fn add_to_menu() -> Result<(), String> {
        let data = data_dir().ok_or("no data folder")?;
        let dir = std::env::current_exe().map_err(|e| e.to_string())?.parent().map(Path::to_path_buf).ok_or("no program folder")?;
        add(&data, &dir)?;
        // desktops notice by themselves; this makes it immediate where the tool exists
        let _ = std::process::Command::new("update-desktop-database").arg(data.join("applications")).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
        Ok(())
    }
    fn add(data: &Path, dir: &Path) -> Result<(), String> {
        for app in [&GUI, &LIVE] {
            let exe = dir.join(app.id);
            if exe.is_file() { write(data, app, &exe).map_err(|e| e.to_string())?; }
        }
        Ok(())
    }
    /// The folder was moved or replaced by a newer one: an entry we wrote whose program is gone gets the new place, and the entry
    /// of this very program a new icon when it has changed.
    pub fn follow() {
        let (Some(data), Ok(exe)) = (data_dir(), std::env::current_exe()) else { return };
        if let Some(dir) = exe.parent() { follow_in(&data, dir); }
    }
    fn follow_in(data: &Path, dir: &Path) {
        for app in [&GUI, &LIVE] {
            let Ok(t) = std::fs::read_to_string(entry_path(data, app)) else { continue };
            let Some(old) = t.lines().find_map(|l| l.strip_prefix("X-ReverseMe-Program=")) else { continue };
            let exe = dir.join(app.id);
            let old = PathBuf::from(old.replace("\\\\", "\\"));
            let other_icon = || std::fs::read(data.join("icons/hicolor/256x256/apps").join(format!("{}.png", app.id))).ok().as_deref() != Some(app.png);
            if exe.is_file() && (!old.exists() || (old == exe && other_icon())) { let _ = write(data, app, &exe); }
        }
    }

    #[cfg(test)]
    #[test]
    fn the_menu_entry_is_written_and_follows_the_program() {
        let base = dirs::cache_dir().unwrap().join("reverseme-gui2/unit-tests/menu");
        let _ = std::fs::remove_dir_all(&base);
        let (data, a, b) = (base.join("data"), base.join("a b$"), base.join("new"));
        for d in [&a, &b] { std::fs::create_dir_all(d).unwrap(); std::fs::write(d.join(GUI.id), "x").unwrap(); }
        add(&data, &a).unwrap();
        let text = || std::fs::read_to_string(entry_path(&data, &GUI)).unwrap();
        assert!(text().contains(&format!("Exec=\"{}/a b\\\\$/reverseme-gui\" %f\n", base.display())), "{}", text());
        let icon = text().lines().find_map(|l| l.strip_prefix("Icon=").map(std::path::PathBuf::from)).unwrap();
        assert!(icon.is_absolute() && icon.is_file(), "{icon:?}");
        assert!(data.join("icons/hicolor/scalable/apps/reverseme-gui.svg").is_file() && !entry_path(&data, &LIVE).exists());
        follow_in(&data, &b);
        assert!(text().contains("a b"));   // still there: left alone
        std::fs::remove_file(a.join(GUI.id)).unwrap();
        follow_in(&data, &b);
        assert!(text().contains("/new/reverseme-gui\" %f"), "{}", text());
        // a newer program with another icon
        let png = data.join("icons/hicolor/256x256/apps/reverseme-gui.png");
        std::fs::write(&png, "old").unwrap();
        follow_in(&data, &b);
        assert_eq!(std::fs::read(&png).unwrap(), GUI.png);
        // one the user wrote is never touched
        std::fs::write(entry_path(&data, &GUI), "[Desktop Entry]\nExec=/gone\n").unwrap();
        follow_in(&data, &b);
        assert!(text().ends_with("Exec=/gone\n"));
    }
}
#[cfg(target_os = "linux")]
pub use menu::{add_to_menu, follow, in_menu};
#[cfg(not(target_os = "linux"))]
pub fn follow() {}
#[cfg(not(target_os = "linux"))]
pub fn in_menu() -> bool { true }
#[cfg(not(target_os = "linux"))]
pub fn add_to_menu() -> Result<(), String> { Ok(()) }

#[cfg(test)]
#[test]
fn the_icons_can_be_read() {
    for a in [&GUI, &LIVE] { let i = eframe::icon_data::from_png_bytes(a.png).unwrap(); assert_eq!((i.width, i.height), (256, 256)); }
}
