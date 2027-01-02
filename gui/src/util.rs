//! Small helpers shared by every module: hex, atomic file writes, text.
use std::io::Write;
use std::path::Path;

/// Parse `0x1A30`, `1A30h`, `6704` or `sub_180001A30` style numbers.
pub fn parse_num(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).ok();
    }
    if let Some(h) = t.strip_prefix("sub_") {
        return u64::from_str_radix(h, 16).ok();
    }
    if let Some(h) = t.strip_suffix('h') {
        if let Ok(v) = u64::from_str_radix(h, 16) {
            return Some(v);
        }
    }
    t.parse::<u64>().ok()
}

/// `?name@scope@outer@@YAX...` (an MSVC-decorated C++ function) -> `outer::scope::name`; anything else, constructors
/// and operators included, comes back unchanged. For short labels: the full name stays in the tooltip.
pub fn short_cxx(n: &str) -> String {
    let Some((q, _)) = n.strip_prefix('?').and_then(|r| r.split_once("@@")) else { return n.to_string() };
    let parts: Vec<&str> = q.split('@').collect();
    let ok = |p: &str| p.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if parts.iter().all(|p| ok(p)) { parts.into_iter().rev().collect::<Vec<_>>().join("::") } else { n.to_string() }
}

pub fn hex(v: u64) -> String {
    format!("0x{:X}", v)
}

/// Parse a JSON value that is either a number or a "0x..." string.
pub fn jnum(v: &serde_json::Value) -> Option<u64> {
    match v {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => parse_num(s),
        _ => None,
    }
}

/// Write `data` to `path` by writing a temp file next to it and renaming.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all().ok();
    }
    std::fs::rename(&tmp, path)
}

pub fn file_name(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.to_string())
}

/// A file's real location, for showing and for handing to the engine. Windows gives it as `\\?\C:\...`, a form in which `/` is no separator:
/// a path with `/` added to it then names nothing.
pub fn real_path(p: impl AsRef<std::path::Path>) -> std::io::Result<std::path::PathBuf> { std::fs::canonicalize(p).map(plain_path) }

fn plain_path(p: std::path::PathBuf) -> std::path::PathBuf {
    if !cfg!(windows) { return p; }
    match p.to_str().map(plain_text) { Some(s) => s.into(), None => p }
}

fn plain_text(s: &str) -> String {
    if let Some(r) = s.strip_prefix(r"\\?\UNC\") { return format!(r"\\{r}"); }
    match s.strip_prefix(r"\\?\") { Some(r) if r.as_bytes().get(1) == Some(&b':') => r.into(), _ => s.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_lose_the_form_that_takes_no_slash() {
        for (given, want) in [(r"\\?\C:\Users\a b\x", r"C:\Users\a b\x"), (r"\\?\UNC\server\share\x", r"\\server\share\x"), (r"C:\x", r"C:\x"), (r"\\server\x", r"\\server\x"), ("/home/x", "/home/x"),
            (r"\\?\Volume{1}\x", r"\\?\Volume{1}\x"), (r"\\?\", r"\\?\")] { assert_eq!(plain_text(given), want); }
        let d = real_path(&std::env::temp_dir()).unwrap();
        assert!(d.is_dir() && !d.to_string_lossy().starts_with(r"\\?\"));
    }

    #[test]
    fn short_cxx_names() {
        assert_eq!(short_cxx("?luaL_openlib@@YAXPEAUlua_State@@@Z"), "luaL_openlib");
        assert_eq!(short_cxx("?run@Job@core@@QEAAXXZ"), "core::Job::run");
        for same in ["lua_pcallk", "??0Job@core@@QEAA@XZ", "?x@?$vec@H@@QEAAXXZ", "?"] { assert_eq!(short_cxx(same), same); }
    }
    #[test]
    fn nums() {
        assert_eq!(parse_num("0x10"), Some(16));
        assert_eq!(parse_num("sub_180001A30"), Some(0x180001A30));
        assert_eq!(parse_num("10h"), Some(16));
        assert_eq!(parse_num("12"), Some(12));
        assert_eq!(parse_num("memchr"), None);
    }
}
