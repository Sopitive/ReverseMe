//! Two builds of one file for the Compare view: which module name each opens under.
//!
//! The command line knows a module by its file NAME, and a `dll=` line in the project profile (which the GUI writes
//! when it opens a file) takes precedence over everything else. So opening an older `haloreach.dll` as `haloreach.dll`
//! would re-point that name for every later run, and the GUI could not hold two `haloreach.dll`s open at once anyway
//! (a second open of the same name just switches to the first). A build whose plain name is taken -- registered to
//! another file, open from another file, or the other side's name -- opens under an alias instead: a link
//! `<stem>~<tag>.<ext>` to the real file, where `tag` is what tells its folder apart from the other build's
//! (`haloreach~Feb_2024.dll`). Names and caches follow the file's SHA-256, so an alias sees the same names.
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// Already open as this module.
    Reuse(String),
    /// Open the file itself; its plain name is free (or already means this file).
    Plain(String),
    /// Open through a link `link` (named `name`) to the file.
    Alias { name: String, link: PathBuf },
}

impl Plan {
    pub fn name(&self) -> &str {
        match self {
            Plan::Reuse(n) | Plan::Plain(n) | Plan::Alias { name: n, .. } => n,
        }
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (crate::util::real_path(a), crate::util::real_path(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

fn sanitize(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '-' {
            o.push(c);
        } else if !o.ends_with('_') {
            o.push('_');
        }
    }
    let o = o.trim_matches(|c| c == '_' || c == '-').to_string();
    o.chars().take(24).collect()
}

/// What tells `this` file's folder apart from `other`'s: the deepest folder name that differs, minus the part the
/// two folder names share (`Halo ... - Feb 2024` vs `Halo ...` -> `Feb_2024`).
pub fn tag(this: &Path, other: &Path) -> String {
    let comps = |p: &Path| -> Vec<String> { p.parent().map(|d| d.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect()).unwrap_or_default() };
    let (a, b) = (comps(this), comps(other));
    let (mut i, mut j) = (a.len(), b.len());
    while i > 0 && j > 0 && a[i - 1] == b[j - 1] {
        i -= 1;
        j -= 1;
    }
    let Some(x) = (i > 0).then(|| a[i - 1].clone()) else { return String::new() };
    let y = if j > 0 { b[j - 1].clone() } else { String::new() };
    let (xc, yc): (Vec<char>, Vec<char>) = (x.chars().collect(), y.chars().collect());
    let mut s = 0;
    while s < xc.len() && s < yc.len() && xc[s] == yc[s] {
        s += 1;
    }
    let mut e = 0;
    while e < xc.len() - s && e < yc.len().saturating_sub(s) && xc[xc.len() - 1 - e] == yc[yc.len() - 1 - e] {
        e += 1;
    }
    let mid: String = xc[s..xc.len() - e].iter().collect();
    let t = sanitize(&mid);
    if t.is_empty() { sanitize(&x) } else { t }
}

/// `stem~tag.ext`.
fn alias_name(file: &str, tag: &str) -> String {
    match file.rsplit_once('.') {
        Some((stem, ext)) => format!("{}~{}.{}", stem, tag, ext),
        None => format!("{}~{}", file, tag),
    }
}

/// The module names to open `a` and `b` under.
/// `open`: (module name, the path it was opened from) of every open module; `registered`: the file a module name
/// currently means for the command line (profile / dllpaths.txt), if any; `alias_dir`: where links go.
pub fn plan(a: &Path, b: &Path, open: &[(String, String)], registered: &dyn Fn(&str) -> Option<PathBuf>, alias_dir: &Path) -> (Plan, Plan) {
    let pa = plan_one(a, b, open, registered, alias_dir, None);
    let pb = plan_one(b, a, open, registered, alias_dir, Some(pa.name()));
    (pa, pb)
}

fn plan_one(p: &Path, other: &Path, open: &[(String, String)], registered: &dyn Fn(&str) -> Option<PathBuf>, alias_dir: &Path, taken: Option<&str>) -> Plan {
    if let Some((n, _)) = open.iter().find(|(n, op)| !op.is_empty() && same_file(Path::new(op), p) && Some(n.as_str()) != taken) {
        return Plan::Reuse(n.clone());
    }
    let file = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let free = |name: &str, target: &Path| -> bool {
        let lname = name.to_ascii_lowercase();
        taken.map(|t| t.to_ascii_lowercase() != lname).unwrap_or(true)
            && !open.iter().any(|(n, _)| n.to_ascii_lowercase() == lname)
            && registered(name).map(|r| same_file(&r, target)).unwrap_or(true)
    };
    let plain_ok = !file.contains(' ') && !file.contains('+') && free(&file, p);
    if plain_ok {
        return Plan::Plain(file);
    }
    let mut t = tag(p, other);
    if t.is_empty() {
        t = "other".into();
    }
    for k in 1..100 {
        let name = alias_name(&sanitize_file(&file), &if k == 1 { t.clone() } else { format!("{}-{}", t, k) });
        let link = alias_dir.join(&name);
        // an existing link to this same file can be used again; one to another file cannot
        let link_ok = match std::fs::symlink_metadata(&link) {
            Ok(_) => same_file(&link, p),
            Err(_) => true,
        };
        if link_ok && free(&name, &link) {
            return Plan::Alias { name, link };
        }
    }
    Plan::Alias { name: alias_name(&file, "x"), link: alias_dir.join(alias_name(&file, "x")) }
}

/// A file name the command line can take as one argument: no spaces, no `+` (module+rva).
fn sanitize_file(f: &str) -> String {
    f.chars().map(|c| if c == ' ' || c == '+' { '_' } else { c }).collect()
}

/// The file a module name means in project `root` (profile `dll=` lines first, then dllpaths.txt).
pub fn registered_in(root: &Path, name: &str) -> Option<PathBuf> {
    let base = |p: &str| Path::new(p).file_name().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let want = name.to_ascii_lowercase();
    let rd = root.join(".reverseme");
    if let Ok(t) = std::fs::read_to_string(rd.join("profile")) {
        if let Some(p) = t.lines().filter_map(|l| l.strip_prefix("dll=")).find(|p| base(p.trim()) == want) {
            return Some(PathBuf::from(p.trim()));
        }
    }
    if let Ok(t) = std::fs::read_to_string(rd.join("dllpaths.txt")) {
        if let Some((_, p)) = t.lines().filter_map(|l| l.split_once('\t')).find(|(n, _)| n.trim().to_ascii_lowercase() == want) {
            return Some(PathBuf::from(p.trim()));
        }
    }
    None
}

/// Make (or keep) the alias link to `target`.
pub fn make_link(link: &Path, target: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(link).is_ok() {
        if same_file(link, target) {
            return Ok(());
        }
        return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, format!("{} exists and is another file", link.display())));
    }
    if let Some(d) = link.parent() {
        std::fs::create_dir_all(d)?;
    }
    let target = crate::util::real_path(target)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(&target, link).or_else(|_| std::fs::hard_link(&target, link)).or_else(|_| std::fs::copy(&target, link).map(|_| ()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "/mnt/x/SteamLibrary/steamapps/common/MCC Old Versions/Halo The Master Chief Collection - Feb 2024/haloreach/haloreach.dll";
    const B: &str = "/mnt/x/SteamLibrary/steamapps/common/Halo The Master Chief Collection/haloreach/haloreach.dll";
    const BO: &str = "/mnt/x/SteamLibrary/steamapps/common/Halo The Master Chief Collection/haloreach/haloreach.orig.dll";

    #[test]
    fn tags_name_what_differs() {
        assert_eq!(tag(Path::new(A), Path::new(B)), "Feb_2024");
        // the other side's folder is a prefix of this one: its own whole name
        assert_eq!(tag(Path::new(B), Path::new(A)), "Halo_The_Master_Chief_Co");
        assert_eq!(tag(Path::new("/w/v1.2/x.dll"), Path::new("/w/v1.3/x.dll")), "2");
        assert_eq!(tag(Path::new("/w/old/x.dll"), Path::new("/w/new/x.dll")), "old");
    }

    #[test]
    fn same_name_builds_get_an_alias_and_a_free_name_stays_plain() {
        let dir = Path::new("/nonexistent/versions");
        // haloreach.dll is registered to the current build (B): the old one (A) must not take the name
        let reg = |n: &str| (n == "haloreach.dll").then(|| PathBuf::from(B));
        let (pa, pb) = plan(Path::new(A), Path::new(BO), &[], &reg, dir);
        assert_eq!(pa, Plan::Alias { name: "haloreach~Feb_2024.dll".into(), link: dir.join("haloreach~Feb_2024.dll") });
        assert_eq!(pb, Plan::Plain("haloreach.orig.dll".into()));
        // two files both named haloreach.dll, nothing registered: A keeps the plain name, B is aliased
        let none = |_: &str| None;
        let (pa, pb) = plan(Path::new(A), Path::new(B), &[], &none, dir);
        assert_eq!(pa, Plan::Plain("haloreach.dll".into()));
        assert_eq!(pb.name(), "haloreach~Halo_The_Master_Chief_Co.dll");
        // an open module of that name (from another file) blocks the plain name too
        let open = vec![("haloreach.dll".to_string(), "/elsewhere/haloreach.dll".to_string())];
        let (pa, _) = plan(Path::new(A), Path::new(BO), &open, &none, dir);
        assert!(matches!(pa, Plan::Alias { .. }));
    }

    #[test]
    fn an_open_module_of_the_same_file_is_reused() {
        let d = std::env::temp_dir().join(format!("rmgui-versions-{}", std::process::id()));
        std::fs::create_dir_all(d.join("old")).unwrap();
        std::fs::create_dir_all(d.join("new")).unwrap();
        let (a, b) = (d.join("old/m.dll"), d.join("new/m.dll"));
        std::fs::write(&a, b"a").unwrap();
        std::fs::write(&b, b"b").unwrap();
        let links = d.join("links");
        let none = |_: &str| None;
        let (pa, pb) = plan(&a, &b, &[], &none, &links);
        let Plan::Alias { name, link } = pb.clone() else { panic!("{pb:?}") };
        assert_eq!((pa.name(), name.as_str()), ("m.dll", "m~new.dll"));
        make_link(&link, &b).unwrap();
        make_link(&link, &b).unwrap(); // again: kept
        assert!(make_link(&link, &a).is_err()); // never re-pointed at another file
        assert_eq!(std::fs::read(&link).unwrap(), b"b");
        // both open now (A plainly, B through its link): both are reused
        let open = vec![("m.dll".to_string(), a.to_string_lossy().into_owned()), ("m~new.dll".to_string(), link.to_string_lossy().into_owned())];
        let (pa, pb) = plan(&a, &b, &open, &none, &links);
        assert_eq!((pa, pb), (Plan::Reuse("m.dll".into()), Plan::Reuse("m~new.dll".into())));
        // the link exists already: planning again with nothing open picks the same alias (no -2)
        let (_, pb) = plan(&a, &b, &[("m.dll".to_string(), a.to_string_lossy().into_owned())], &none, &links);
        assert_eq!(pb.name(), "m~new.dll");
        std::fs::remove_dir_all(&d).ok();
    }
}
