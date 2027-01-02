//! Once: what was named in the app before it shared the command line's store (app/apply.rs shared_store) is added to that store.
//! Lines are only added there, the newer record of a function wins, and the app's old files stay as they are.
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::Path;

const DONE: &str = "names-shared.txt";

struct Rec { ts: String, what: String, line: String }

fn last_records(p: &Path, keep_lines: bool) -> std::io::Result<HashMap<u64, Rec>> {
    let mut out = HashMap::new();
    let mut f = std::io::BufReader::new(std::fs::File::open(p)?);
    let mut l = vec![];
    while { l.clear(); f.read_until(b'\n', &mut l)? > 0 } {
        let Ok(r) = serde_json::from_slice::<serde_json::Value>(&l) else { continue };
        let Some(rva) = crate::util::jnum(&r["rva"]) else { continue };
        let line = if keep_lines { String::from_utf8_lossy(&l).trim_end().to_string() } else { String::new() };
        out.insert(rva, Rec { ts: r["ts"].as_str().unwrap_or("").to_string(), what: format!("{}\x1f{}\x1f{}", r["name"].as_str().unwrap_or(""), r["tags"], r["note"].as_str().unwrap_or("")), line });
    }
    Ok(out)
}

/// Add to `to` what `from` knows better; the number of records added.
fn merge_file(from: &Path, to: &Path) -> std::io::Result<usize> {
    let old = last_records(from, true)?;
    let have = if to.is_file() { last_records(to, false)? } else { HashMap::new() };
    let mut add: Vec<(&u64, &Rec)> = old.iter().filter(|(rva, r)| match have.get(rva) {
        None => r.what != "\x1f[]\x1f" && r.what != "\x1fnull\x1f",   // (an entry that was taken away and is not there anyway)
        Some(h) => r.ts > h.ts && r.what != h.what,
    }).collect();
    if add.is_empty() { return Ok(0); }
    add.sort_by_key(|(rva, _)| **rva);
    let torn = std::fs::read(to).map(|b| b.last().is_some_and(|c| *c != b'\n')).unwrap_or(false);
    let mut text = String::from(if torn { "\n" } else { "" });
    for (_, r) in &add { text.push_str(&r.line); text.push('\n'); }
    std::fs::OpenOptions::new().append(true).create(true).open(to)?.write_all(text.as_bytes())?;
    Ok(add.len())
}

/// `old` = the app's own `.reverseme`, `shared` = the store it uses now. None: nothing to do (or done before).
pub fn merge_once(old: &Path, shared: &Path) -> Option<Result<String, String>> {
    let from = old.join("annotations");
    if old.join(DONE).exists() || !from.is_dir() || crate::util::real_path(&from).ok() == crate::util::real_path(shared).ok() { return None; }
    let run = || -> std::io::Result<(usize, usize)> {
        let (mut n, mut files) = (0, 0);
        for e in std::fs::read_dir(&from)? {
            let e = e?;
            let (p, name) = (e.path(), e.file_name());
            if p.is_file() && p.extension().is_some_and(|x| x == "jsonl") {
                let k = merge_file(&p, &shared.join(&name))?;
                n += k;
                files += (k > 0) as usize;
            } else if p.is_dir() {   // comments, types, number formats: what the other store has no file for
                let to = shared.join(&name);
                std::fs::create_dir_all(&to)?;
                for c in std::fs::read_dir(&p)? {
                    let c = c?;
                    if c.path().is_file() && !to.join(c.file_name()).exists() { std::fs::copy(c.path(), to.join(c.file_name()))?; }
                }
            }
        }
        Ok((n, files))
    };
    Some(match run() {
        Ok((n, files)) => {
            let m = format!("{n} name(s) and note(s) for {files} program(s) added to {}", shared.display());
            std::fs::write(old.join(DONE), format!("{m}\nThe files here are as they were; the app no longer uses them.\n")).ok();
            Ok(m)
        }
        Err(e) => Err(e.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newer_name_wins_and_nothing_is_lost() {
        let d = std::env::temp_dir().join(format!("rmgui-merge-{}", std::process::id()));
        let (old, shared) = (d.join("old"), d.join("shared"));
        std::fs::create_dir_all(old.join("annotations/comments")).unwrap();
        std::fs::create_dir_all(&shared).unwrap();
        let rec = |rva: &str, name: &str, ts: &str| format!("{{\"rva\":\"{rva}\",\"name\":\"{name}\",\"tags\":[],\"note\":\"\",\"ts\":\"{ts}\"}}\n");
        let mine = rec("0x10", "gui_newer", "2026-12-02") + &rec("0x20", "gui_older", "2026-01-01") + &rec("0x30", "gui_first", "2026-01-01") + &rec("0x30", "gui_only", "2026-01-02") + &rec("0x40", "same", "2026-12-02") + &rec("0x50", "", "2026-12-02");
        let theirs = rec("0x10", "cli_older", "2026-12-01") + &rec("0x20", "cli_newer", "2026-12-01") + rec("0x40", "same", "2026-12-01").trim_end();
        std::fs::write(old.join("annotations/aa.jsonl"), &mine).unwrap();
        std::fs::write(shared.join("aa.jsonl"), &theirs).unwrap();
        std::fs::write(old.join("annotations/comments/aa.jsonl"), "c").unwrap();
        assert!(merge_once(&old, &shared).unwrap().unwrap().starts_with("2 name(s)"));
        let now = std::fs::read_to_string(shared.join("aa.jsonl")).unwrap();
        assert!(now.starts_with(&theirs), "what was there stays");
        let l = last_records(&shared.join("aa.jsonl"), false).unwrap();
        let name = |r: u64| l[&r].what.split('\x1f').next().unwrap().to_string();
        assert_eq!([name(0x10), name(0x20), name(0x30), name(0x40)], ["gui_newer", "cli_newer", "gui_only", "same"]);
        assert!(!l.contains_key(&0x50));
        assert_eq!(std::fs::read_to_string(shared.join("comments/aa.jsonl")).unwrap(), "c");
        assert_eq!(std::fs::read_to_string(old.join("annotations/aa.jsonl")).unwrap(), mine);
        assert!(merge_once(&old, &shared).is_none(), "once");
        std::fs::remove_dir_all(&d).ok();
    }

    /// The merge on copies of real stores: `RM_TEST_OLD=<.reverseme> RM_TEST_SHARED=<annotations>`
    #[test]
    #[ignore]
    fn on_copies_of_real_stores() {
        let t = std::time::Instant::now();
        println!("{:?} in {} ms", merge_once(Path::new(&std::env::var("RM_TEST_OLD").unwrap()), Path::new(&std::env::var("RM_TEST_SHARED").unwrap())), t.elapsed().as_millis());
    }
}
