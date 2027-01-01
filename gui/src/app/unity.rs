//! Unity games (IL2CPP): the file that names a game's compiled C#, next to the program.
use std::path::{Path, PathBuf};

/// `<Game>_Data/il2cpp_data/Metadata/global-metadata.dat` (or the file itself) beside GameAssembly.dll. The engine looks in the same places.
pub fn metadata(program: &Path) -> Option<PathBuf> {
    let dir = program.parent()?;
    let tail = Path::new("il2cpp_data/Metadata/global-metadata.dat");
    let data = std::fs::read_dir(dir).ok()?.flatten().filter(|e| e.file_name().to_string_lossy().ends_with("_Data")).map(|e| e.path().join(tail));
    [dir.join("global-metadata.dat"), dir.join(tail)].into_iter().chain(data).find(|p| p.is_file())
}

impl super::core::Loaded {
    /// The open program's metadata file; looked for once.
    pub fn unity(&self) -> Option<&PathBuf> {
        let md = &self.md;
        self.extra.unity.get_or_init(|| metadata(Path::new(if md.open_path.is_empty() { &md.path } else { &md.open_path }))).as_ref()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn found_where_unity_puts_it() {
        let d = std::env::temp_dir().join(format!("rm-unity-{}", std::process::id()));
        let game = d.join("GameAssembly.dll");
        let m = d.join("My Game_Data/il2cpp_data/Metadata");
        std::fs::create_dir_all(&m).unwrap();
        assert_eq!(super::metadata(&game), None);
        std::fs::write(m.join("global-metadata.dat"), b"x").unwrap();
        assert_eq!(super::metadata(&game), Some(m.join("global-metadata.dat")));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
