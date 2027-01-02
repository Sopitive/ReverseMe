//! Names other programs write (an agent, the command line) show up by themselves: a thread follows the name store of every open
//! file, and what was added is applied where it is -- the function list, the tabs and the code on screen, which keeps its place.
use super::core::*;
use super::jobs::Jobs;
use super::slot::Slot;
use super::tabs::TabKind;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const EVERY: Duration = Duration::from_millis(400);
/// More new records than this at once is an import: the whole table is read again.
const MANY: usize = 2000;

#[derive(Clone, Debug, PartialEq)]
pub struct NewName {
    pub rva: u64,
    /// As it is shown (`?` after a guess); None: the record takes the name away.
    pub name: Option<String>,
}

struct Followed {
    module: String,
    dir: PathBuf,
    sha16: String,
    /// The name store as far as it has been read.
    at: u64,
    /// The module's other records (comments, types, number formats, patches): when each was last written.
    side: Vec<Option<(std::time::SystemTime, u64)>>,
}

#[derive(Default)]
pub struct NamesWatch {
    files: Arc<Mutex<Vec<Followed>>>,
    running: bool,
}

/// The store file's size now: taken BEFORE the names are read, so a record written meanwhile is seen twice, never missed.
pub fn store_size(dir: &Path, sha: &str) -> u64 {
    sha.get(..16).and_then(|s| std::fs::metadata(dir.join(format!("{s}.jsonl"))).ok()).map_or(0, |m| m.len())
}

/// Comments and number formats are painted by the app; the rest changes the code the engine prints.
const LIGHT: usize = 2;

fn side_state(dir: &Path, sha16: &str) -> Vec<Option<(std::time::SystemTime, u64)>> {
    [format!("comments/{sha16}.jsonl"), format!("numfmt/{sha16}.jsonl"), format!("patches/{sha16}.jsonl"), format!("usertypes/{sha16}.types.json"), format!("usertypes/{sha16}.applied.json")]
        .iter().map(|f| std::fs::metadata(dir.join(f)).ok().and_then(|m| Some((m.modified().ok()?, m.len())))).collect()
}

/// The records in `text`, whole lines only: what they name, and how many bytes were taken.
pub fn parse_new(text: &[u8]) -> (Vec<NewName>, u64) {
    let Some(end) = text.iter().rposition(|b| *b == b'\n') else { return (vec![], 0) };
    let mut out: Vec<NewName> = vec![];
    for l in text[..end].split(|b| *b == b'\n') {
        let Ok(r) = serde_json::from_slice::<serde_json::Value>(l) else { continue };
        let Some(rva) = crate::util::jnum(&r["rva"]) else { continue };
        let n = r["name"].as_str().unwrap_or("");
        let guess = r["confidence"] == "low" || n.len() > 5 && n.ends_with("_PROP");   // Names.h IsGuess
        let name = (!n.is_empty()).then(|| if guess { format!("{n}?") } else { n.to_string() });
        out.push(NewName { rva, name });
    }
    // the last record of a function counts
    let mut seen = std::collections::HashSet::new();
    let mut last: Vec<NewName> = out.into_iter().rev().filter(|n| seen.insert(n.rva)).collect();
    last.reverse();
    (last, end as u64 + 1)
}

enum Seen { Nothing, Names(Vec<NewName>), All }

impl Followed {
    fn look(&mut self) -> Seen {
        let now = store_size(&self.dir, &self.sha16);
        if now == self.at { return Seen::Nothing; }
        if now < self.at || now - self.at > 4 << 20 { self.at = now; return Seen::All; }
        let mut buf = vec![];
        let read = std::fs::File::open(self.dir.join(format!("{}.jsonl", self.sha16))).and_then(|mut f| { f.seek(SeekFrom::Start(self.at))?; f.take(now - self.at).read_to_end(&mut buf) });
        if read.is_err() { return Seen::Nothing; }
        let (names, used) = parse_new(&buf);
        self.at += used;
        // template names are shown shortened by the engine's own rules: it is asked
        if names.len() > MANY || names.iter().any(|n| n.name.as_ref().is_some_and(|x| x.contains('<'))) { return Seen::All; }
        if names.is_empty() { Seen::Nothing } else { Seen::Names(names) }
    }
}

impl NamesWatch {
    /// Follow `module` from `at` bytes into its store on.
    pub fn follow(&mut self, jobs: &Jobs, module: &str, dir: PathBuf, sha: &str, at: u64) {
        let Some(sha16) = sha.get(..16).map(String::from) else { return };
        {
            let mut g = self.files.lock().unwrap();
            g.retain(|f| f.module != module);
            let side = side_state(&dir, &sha16);
            g.push(Followed { module: module.to_string(), dir, sha16, at, side });
        }
        if std::mem::replace(&mut self.running, true) { return; }
        let (files, jobs) = (Arc::downgrade(&self.files), jobs.clone());
        std::thread::spawn(move || loop {
            std::thread::sleep(EVERY);
            let Some(files) = files.upgrade() else { return };   // the app is gone
            for f in files.lock().unwrap().iter_mut() {
                let m = f.module.clone();
                match f.look() {
                    Seen::Nothing => {}
                    Seen::Names(n) => jobs.post(move |core| core.names_arrived(&m, n)),
                    Seen::All => jobs.post(move |core| core.refresh_names(&m)),
                }
                let side = side_state(&f.dir, &f.sha16);
                if side != f.side {
                    let code = side.get(LIGHT..) != f.side.get(LIGHT..);
                    f.side = side;
                    let m = f.module.clone();
                    jobs.post(move |core| core.notes_arrived(&m, code));
                }
            }
        });
    }
}

/// `name` as a whole word of `text`.
fn mentions(text: &str, name: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    !name.is_empty() && text.match_indices(name).any(|(i, _)| {
        !text[..i].chars().next_back().is_some_and(word) && !text[i + name.len()..].chars().next().is_some_and(word)
    })
}

impl Core {
    /// Names written elsewhere for functions (or data) of `module`.
    pub fn names_arrived(&mut self, module: &str, new: Vec<NewName>) {
        let Some(l) = self.module(module) else { return };
        let mut gone: Vec<String> = vec![];   // the names that are on screen now and no longer right
        let (mut data, mut changed) = (false, 0);
        {
            let base = l.md.image_base;
            let md = Arc::make_mut(&mut l.md);
            for n in &new {
                let Some(i) = md.index_of(n.rva) else { data = true; continue };
                let f = &mut md.funcs[i];
                if f.name.starts_with("shared_stub_") { continue; }
                let to = n.name.clone().unwrap_or_else(|| format!("sub_{:X}", base + n.rva));
                if f.name == to { continue; }
                gone.push(std::mem::replace(&mut f.name, to));
                f.named = n.name.is_some();
                changed += 1;
            }
        }
        if changed == 0 && !data { return; }
        if changed > 0 {
            l.names = Arc::new(super::modules::name_map(&l.md));
            l.list.dirty = true;
            l.extra.libs.dirty = true;
        }
        let gone: Vec<String> = gone.iter().flat_map(|g| [g.trim_end_matches('?').replace("::", "__"), g.trim_end_matches('?').to_string()]).collect();
        self.renew_texts(module, |d| data || gone.iter().any(|g| mentions(&d.text, g)));
        if changed == 1 {
            let n = new.iter().rev().find_map(|n| n.name.clone());
            if let Some(n) = n { self.log.push(format!("{module}: named {n} by another program")); }
        } else if changed > 1 { self.log.push(format!("{module}: {changed} names from another program")); }
    }

    /// Comments, types, number formats or patches of `module` were written (here or elsewhere).
    pub fn notes_arrived(&mut self, module: &str, code: bool) {
        if self.loaded().is_some_and(|l| l.md.name == module) { self.load_comments(); self.load_numfmts(); }
        if !code { return; }
        // the running engine has read the types and patches already: a new one is started
        let m = module.to_string();
        self.jobs.spawn(format!("Types or patches of {m} changed"), |be, _| { be.invalidate_warm(); Ok(()) }, move |core, _| core.renew_texts(&m, |_| true));
    }

    /// Decompile again what `stale` says is out of date. What is on screen stays there until the new text is ready.
    fn renew_texts(&mut self, module: &str, stale: impl Fn(&DecompDoc) -> bool) {
        let Some(l) = self.module(module) else { return };
        let shown: Vec<u64> = l.tabs.get(l.active).into_iter().chain(l.in_view.iter()).filter_map(|t| if let TabKind::Function(r) = t { Some(*r) } else { None }).collect();
        let mut again = vec![];
        for (rva, st) in l.fns.iter_mut() {
            let Some(d) = st.decomp_raw.as_ref().or(st.decomp.ready()) else { continue };
            if !stale(d) { continue; }
            if shown.contains(rva) { again.push(*rva); } else { st.decomp = Slot::Empty; st.decomp_raw = None; }
            st.callers = Slot::Empty;
            st.callees = Slot::Empty;
        }
        for r in again { self.redecompile_quietly(module, r); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_torn_lines() {
        let t = b"{\"rva\":\"0x10\",\"name\":\"a\",\"confidence\":\"high\"}\n{\"rva\":\"0x10\",\"name\":\"b\",\"confidence\":\"high\"}\nnot json\n{\"rva\":\"0x20\",\"name\":\"g\",\"confidence\":\"low\"}\n{\"rva\":\"0x30\",\"name\":\"\"}\n{\"rva\":\"0x40\",\"na";
        let (n, used) = parse_new(t);
        assert_eq!(n, vec![NewName { rva: 0x10, name: Some("b".into()) }, NewName { rva: 0x20, name: Some("g?".into()) }, NewName { rva: 0x30, name: None }]);
        assert_eq!(&t[used as usize..], b"{\"rva\":\"0x40\",\"na");
        assert_eq!(parse_new(b"{\"rva\":1"), (vec![], 0));
    }

    #[test]
    fn whole_words() {
        assert!(mentions("x = sub_10(1);", "sub_10"));
        assert!(!mentions("x = sub_100(1);", "sub_10"));
        assert!(!mentions("my_sub_10", "sub_10"));
    }

    #[test]
    fn a_store_that_grows_is_followed() {
        let d = std::env::temp_dir().join(format!("rmgui-names-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("0123456789abcdef.jsonl");
        std::fs::write(&p, "{\"rva\":\"0x10\",\"name\":\"old\"}\n").unwrap();
        let mut f = Followed { module: "m".into(), dir: d.clone(), sha16: "0123456789abcdef".into(), at: store_size(&d, "0123456789abcdef00"), side: vec![] };
        assert!(matches!(f.look(), Seen::Nothing));
        let add = |s: &str| { use std::io::Write; std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(s.as_bytes()).unwrap(); };
        add("{\"rva\":\"0x10\",\"name\":\"new\"}\n{\"rva\":\"0x2");
        assert!(matches!(f.look(), Seen::Names(n) if n == [NewName { rva: 0x10, name: Some("new".into()) }]));
        assert!(matches!(f.look(), Seen::Nothing));
        add("0\",\"name\":\"late\"}\n");
        assert!(matches!(f.look(), Seen::Names(n) if n == [NewName { rva: 0x20, name: Some("late".into()) }]));
        std::fs::write(&p, "{}\n").unwrap();   // replaced by something shorter
        assert!(matches!(f.look(), Seen::All));
        std::fs::remove_dir_all(&d).ok();
    }
}
