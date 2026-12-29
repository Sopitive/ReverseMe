//! File > Shared names (pool): push this module's names to a pool folder, find the names a pool has for its
//! functions (`pool <m> pull --json`), and apply them (`pool <m> pull --apply`). The CLI does the matching
//! (docs/POOL.md); this keeps the dialog state and runs the three jobs. Drawn in `ui/pooldlg.rs`.
use super::core::Core;
use super::slot::Slot;
use crate::rm::RmError;

#[derive(Clone, Debug)]
pub enum PoolAct {
    Show,
    Close,
    Push,
    Find,
    Apply,
}

/// One proposed name.
#[derive(Clone, Debug, PartialEq)]
pub struct PoolRow {
    pub rva: u64,
    pub name: String,
    /// "exact", "fuzzy A" or "fuzzy P".
    pub how: String,
    pub sources: u32,
    pub existing: String,
    pub existing_by: String,
}

impl PoolRow {
    /// The function has no name yet (an apply writes it).
    pub fn is_new(&self) -> bool { self.existing.is_empty() }
    /// The function has a different name already (apply keeps it; worth a look).
    pub fn differs(&self) -> bool { !self.existing.is_empty() && self.existing != self.name }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PoolFound {
    pub pools: u32,
    pub exact: u32,
    pub fuzzy: u32,
    pub new: u32,
    pub same: u32,
    pub differs: u32,
    pub ambiguous: u32,
    pub rows: Vec<PoolRow>,
}

/// Which rows the table shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum PoolShow { #[default] New, Differ, All }

/// Where Push sends this build's names.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum PushTo { #[default] Folder, Team }

#[derive(Default)]
pub struct PoolDlg {
    /// Find names also asks the team's private pool on its team server.
    pub use_team: bool,
    pub push_to: PushTo,
    pub folder: String,
    pub as_name: String,
    pub notes: bool,
    pub push_fuzzy: bool,
    pub find_fuzzy: bool,
    pub found: Slot<PoolFound>,
    pub show: PoolShow,
    pub filter: String,
    /// The last push / apply summary line.
    pub status: String,
    pub busy: bool,
}

/// `pool <m> pull --json` -> rows (pure: unit-tested below).
pub fn parse_pull(json: &str) -> Result<PoolFound, String> {
    let v: serde_json::Value = serde_json::from_str(json.trim()).map_err(|e| format!("pool pull: unexpected output ({e})"))?;
    let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let mut f = PoolFound { pools: n("pools"), exact: n("exact"), fuzzy: n("fuzzy"), new: n("new"), same: n("same"), differs: n("differs"), ambiguous: n("ambiguous"), rows: vec![] };
    for r in v.get("names").and_then(|x| x.as_array()).map(|a| a.as_slice()).unwrap_or(&[]) {
        let s = |k: &str| r.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let exact = r.get("exact").and_then(|x| x.as_bool()).unwrap_or(false);
        f.rows.push(PoolRow {
            rva: r.get("rva").and_then(|x| x.as_u64()).unwrap_or(0),
            name: s("name"),
            how: if exact { "exact".into() } else { format!("fuzzy {}", s("tier")) },
            sources: r.get("sources").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            existing: s("existing"),
            existing_by: s("existing_by"),
        });
    }
    Ok(f)
}

/// The rows the table shows for a view and a filter (case-insensitive substring of the name or the existing name).
pub fn visible<'a>(f: &'a PoolFound, show: PoolShow, filter: &str) -> Vec<&'a PoolRow> {
    let q = filter.trim().to_lowercase();
    f.rows.iter()
        .filter(|r| match show { PoolShow::New => r.is_new(), PoolShow::Differ => r.differs(), PoolShow::All => true })
        .filter(|r| q.is_empty() || r.name.to_lowercase().contains(&q) || r.existing.to_lowercase().contains(&q))
        .collect()
}

impl Core {
    fn pool_args(&self, d: &PoolDlg, module: &str, verb: &str) -> Vec<String> {
        let mut a = vec!["pool".to_string(), module.to_string(), verb.to_string()];
        if !d.folder.trim().is_empty() { a.push("--pool".into()); a.push(d.folder.trim().to_string()); }
        a
    }

    pub fn pool(&mut self, act: PoolAct) {
        match act {
            PoolAct::Show => {
                if self.dialogs.pool.is_none() {
                    self.dialogs.pool = Some(PoolDlg { folder: self.settings.pool_dir.clone(), as_name: self.settings.pool_as.clone(), ..Default::default() });
                }
            }
            PoolAct::Close => { if let Some(d) = self.dialogs.pool.as_mut() { d.found.cancel(); } self.dialogs.pool = None; }
            PoolAct::Push => self.pool_push(),
            PoolAct::Find => self.pool_find(),
            PoolAct::Apply => self.pool_apply(),
        }
    }

    /// Remember the folder and the contributor name for next time.
    fn pool_remember(&mut self) {
        let Some(d) = self.dialogs.pool.as_ref() else { return };
        if self.settings.pool_dir != d.folder.trim() || self.settings.pool_as != d.as_name.trim() {
            self.settings.pool_dir = d.folder.trim().to_string();
            self.settings.pool_as = d.as_name.trim().to_string();
            self.settings_dirty = true;
        }
    }

    fn pool_push(&mut self) {
        let Some(module) = self.loaded().map(|l| l.md.name.clone()) else { return };
        self.pool_remember();
        let Some(d) = self.dialogs.pool.as_ref() else { return };
        let mut args = self.pool_args(d, &module, "push");
        if d.push_to == PushTo::Team { args.push("--team".into()); }
        if !d.as_name.trim().is_empty() { args.push("--as".into()); args.push(d.as_name.trim().to_string()); }
        if d.notes { args.push("--notes".into()); }
        if d.push_fuzzy { args.push("--fuzzy".into()); }
        if let Some(d) = self.dialogs.pool.as_mut() { d.busy = true; d.status = "Pushing...".into(); }
        self.log.push(args.join(" "));
        self.jobs.spawn("Pushing names to the pool", move |be, c| {
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            be.cli(&refs, c)
        }, move |core, r: Result<String, RmError>| {
            if let Some(d) = core.dialogs.pool.as_mut() { d.busy = false; }
            match r {
                Ok(out) => {
                    for l in out.lines() { core.log.push(l.to_string()); }
                    let line = out.lines().find(|l| l.contains(" push: ")).map(|l| l.trim_start_matches("// ").to_string()).unwrap_or_else(|| "Pushed".into());
                    if let Some(d) = core.dialogs.pool.as_mut() { d.status = line; }
                    core.toast("Names pushed to the pool");
                }
                Err(e) => { if let Some(d) = core.dialogs.pool.as_mut() { d.status = e.message.clone(); } core.fail(e) }
            }
        });
    }

    fn pool_find(&mut self) {
        let Some(module) = self.loaded().map(|l| l.md.name.clone()) else { return };
        self.pool_remember();
        let Some(d) = self.dialogs.pool.as_ref() else { return };
        let mut args = self.pool_args(d, &module, "pull");
        args.push("--json".into());
        if d.use_team { args.push("--team".into()); }
        if d.find_fuzzy { args.push("--fuzzy".into()); }
        self.log.push(args.join(" "));
        let cancel = self.jobs.spawn("Looking the functions up in the pool", move |be, c| {
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            be.cli(&refs, c).and_then(|out| parse_pull(&out).map_err(|m| RmError::new("pool pull --json", &m)))
        }, move |core, r| {
            if let Some(d) = core.dialogs.pool.as_mut() {
                if let Ok(f) = &r { d.show = if f.new > 0 { PoolShow::New } else if f.differs > 0 { PoolShow::Differ } else { PoolShow::All }; }
                d.found.set(r);
            }
        });
        if let Some(d) = self.dialogs.pool.as_mut() { d.found.start(cancel); d.status.clear(); }
    }

    fn pool_apply(&mut self) {
        let Some(l) = self.loaded() else { return };
        let (module, src_path) = (l.md.name.clone(), if l.md.open_path.is_empty() { l.md.path.clone() } else { l.md.open_path.clone() });
        let Some(d) = self.dialogs.pool.as_ref() else { return };
        let mut args = self.pool_args(d, &module, "pull");
        args.push("--apply".into());
        if d.use_team { args.push("--team".into()); }
        if d.find_fuzzy { args.push("--fuzzy".into()); }
        if let Some(d) = self.dialogs.pool.as_mut() { d.busy = true; }
        self.log.push(args.join(" "));
        self.jobs.spawn("Applying pool names", move |be, c| {
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            be.cli(&refs, c)
        }, move |core, r: Result<String, RmError>| {
            if let Some(d) = core.dialogs.pool.as_mut() { d.busy = false; }
            match r {
                Ok(out) => {
                    for l in out.lines() { core.log.push(l.to_string()); }
                    let line = out.lines().find(|l| l.contains("wrote ") || l.contains("apply: ")).map(|l| l.trim_start_matches("// ").to_string()).unwrap_or_default();
                    if let Some(d) = core.dialogs.pool.as_mut() { d.status = line; d.found = Slot::Empty; }
                    core.toast("Pool names applied");
                    if !src_path.is_empty() { core.open_path_opts(src_path.clone(), true); }   // reload so the names show everywhere
                }
                Err(e) => core.fail(e),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{"module":"m.dll","sha256":"ab","pools":2,"exact":2,"fuzzy":1,"new":1,"same":1,"differs":1,"ambiguous":3,"generic":0,"callee_rejected":0,"multi":0,"names":[
        {"rva":4096,"name":"inflate","exact":true,"tier":"X","sources":2,"existing":"","existing_by":""},
        {"rva":8192,"name":"deflate","exact":true,"tier":"X","sources":1,"existing":"deflate","existing_by":"sig:zlib"},
        {"rva":12288,"name":"c_foo::bar","exact":false,"tier":"A","sources":1,"existing":"Foo_DoBar","existing_by":"proj"}]}"#;

    #[test]
    fn parses_counts_and_rows() {
        let f = parse_pull(SAMPLE).unwrap();
        assert_eq!((f.pools, f.exact, f.fuzzy, f.new, f.same, f.differs, f.ambiguous), (2, 2, 1, 1, 1, 1, 3));
        assert_eq!(f.rows.len(), 3);
        assert_eq!(f.rows[0], PoolRow { rva: 0x1000, name: "inflate".into(), how: "exact".into(), sources: 2, existing: String::new(), existing_by: String::new() });
        assert_eq!(f.rows[2].how, "fuzzy A");
    }

    #[test]
    fn views_and_filter() {
        let f = parse_pull(SAMPLE).unwrap();
        assert_eq!(visible(&f, PoolShow::New, "").iter().map(|r| r.rva).collect::<Vec<_>>(), vec![0x1000]);
        assert_eq!(visible(&f, PoolShow::Differ, "").iter().map(|r| r.rva).collect::<Vec<_>>(), vec![0x3000]);
        assert_eq!(visible(&f, PoolShow::All, "FOO").len(), 1);   // matches the existing name too, any case
        assert_eq!(visible(&f, PoolShow::All, "").len(), 3);
    }

    #[test]
    fn rejects_non_json() {
        assert!(parse_pull("[ERROR] no pool files").is_err());
    }
}
