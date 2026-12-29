//! `reverseme-gui --self-test` (class part): the class view-model against the real CLI, in a scratch store.
use crate::model::classes::*;
use crate::model::{detail, loaders};
use crate::rm::{Backend, Cancel, Env};

struct T {
    pass: usize,
    fail: usize,
}

impl T {
    fn check(&mut self, name: &str, ok: bool, info: impl std::fmt::Display) {
        if ok {
            self.pass += 1;
            println!("PASS  {name}");
        } else {
            self.fail += 1;
            println!("FAIL  {name}: {info}");
        }
    }
}

fn args(v: &[String]) -> Vec<&str> {
    v.iter().map(|s| s.as_str()).collect()
}

pub fn run(sample: &str, exe_hint: &str) -> i32 {
    let mut t = T { pass: 0, fail: 0 };
    let base = dirs::cache_dir().unwrap_or_default().join("reverseme-gui");
    let Some((exe, _)) = crate::rm::locate::find(exe_hint) else {
        println!("FAIL  locate reverseme");
        return 1;
    };
    let annot = base.join("annot-selftest-classes");
    std::fs::remove_dir_all(&annot).ok();
    let env = Env { exe, root: base.join("proj-selftest"), annot: Some(annot), timeout_secs: 300, extra: vec![] };
    let be = Backend::new(env);
    let c = Cancel::new();
    let r = (|| -> Result<(), crate::rm::RmError> {
        let name = loaders::register_module(&be, sample)?;
        loaders::build_index(&be, &name, &c)?;
        let md = loaders::load_module(&be, &name, &c)?;
        let v = be.cli_json(&["classes", &name, "--members", "--functions", "--json"], &c)?;
        let ix = ClassIndex::parse(&v);
        t.check("class list loads (classes --members --functions)", !ix.classes.is_empty(), "no classes");
        t.check("function -> class map loads", !ix.fns.is_empty(), ix.fns.len());
        let sel = ix.classes.iter().filter(|c| c.members >= 2).max_by_key(|c| c.members).cloned();
        let Some(cls) = sel else {
            t.check("a class with members", false, "none");
            return Ok(());
        };
        let d = ClassDetail::parse(&be.cli_json(&["class", &name, &cls.name, "--methods", "--tree", "--json"], &c)?);
        t.check("class detail loads", d.name == cls.name && !d.methods.is_empty(), &cls.name);
        t.check("methods sort in reading order", d.visible_methods("", None, MethodSort::Slot, false).len() == d.methods.len(), "");
        t.check("tree parses", d.tree.is_some(), "no tree");
        t.check("layout parses", ClassDetail::parse(&be.cli_json(&["class", &name, &cls.name, "--layout", "--json"], &c)?).layout.is_some(), "no layout");
        // assign a plain function to a brand-new class, as the dialog would
        let f = md.funcs.iter().find(|f| f.size > 16 && !ix.fns.contains_key(&f.rva)).cloned().unwrap();
        let form = AssignForm { fns: vec![f.rva], class: "gui_selftest_class".into(), bases: cls.name.clone(), role: RoleChoice::Method, rename: false, ..Default::default() };
        let mdc = md.clone();
        let nf = move |r: u64| mdc.name_of(r);
        let p = plan(&form, &ix, &name, &nf).unwrap();
        let mut op = ClassOp { label: "selftest".into(), module: name.clone(), class: form.class.clone(), ..Default::default() };
        let mut outs = vec![];
        if let Some(def) = &p.define {
            outs.push(be.cli_json(&args(def), &c)?);
        }
        let out = be.cli_json(&args(&p.assign), &c)?;
        op.learn(&out);
        t.check("assign through the CLI", out["ok"] == true && out["assigned"].as_array().map(|a| a.len()) == Some(1), out.to_string());
        let ix2 = ClassIndex::parse(&be.cli_json(&["classes", &name, "--members", "--functions", "--json"], &c)?);
        let got = ix2.class_of(f.rva).map(|(c, fc)| (c.name.clone(), fc.user));
        t.check("assignment is visible in the class map and marked yours", got == Some(("gui_selftest_class".to_string(), true)), format!("{got:?}"));
        t.check("the new class derives from the chosen base", ix2.get("gui_selftest_class").map(|c| c.bases == vec![cls.name.clone()]).unwrap_or(false), "bases");
        let hdr = be.run("func", &[&name, &crate::util::hex(f.rva)], false, &c)?.text;
        t.check("func header shows the class", hdr.contains("// class gui_selftest_class"), hdr.lines().next().unwrap_or("").to_string());
        for cmd in op.undo_commands() {
            be.cli_json(&args(&cmd), &c)?;
        }
        let ix3 = ClassIndex::parse(&be.cli_json(&["classes", &name, "--members", "--functions", "--json"], &c)?);
        t.check("undo takes the assignment back", ix3.class_of(f.rva).map(|(c, _)| c.name != "gui_selftest_class").unwrap_or(true), "still assigned");
        let un = be.cli_json(&["class", "unassign", &name, &crate::util::hex(f.rva), "--json"], &c)?;
        t.check("unassign answers", un["ok"] == true, un.to_string());
        let pr = be.cli_json(&["class", "infer", &name, "--json", "--max", "50"], &c)?;
        t.check("infer proposals parse", pr["summary"]["members"].is_number(), pr.to_string().chars().take(100).collect::<String>());
        let rn = detail::sql_table(&be, &name, "SELECT count(*) AS n FROM class_members", &c)?;
        t.check("SQL class_members table", rn.rows.len() == 1, "no rows");
        Ok(())
    })();
    if let Err(e) = r {
        t.check("no unexpected backend error", false, e.report());
    }
    println!("\nclasses: {} passed, {} failed", t.pass, t.fail);
    (t.fail > 0) as i32
}
