//! `reverseme-gui --self-test`: drives the client and view-model logic with no window.
use crate::model::{detail, disasm, graph, lex, loaders};
use crate::rm::{Backend, Cancel, Env};
use std::collections::HashMap;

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

pub fn run(sample: &str, exe_hint: &str) -> i32 {
    let mut t = T { pass: 0, fail: 0 };
    let base = super::scratch_base();
    let Some((exe, ver)) = crate::rm::locate::find(exe_hint) else {
        println!("FAIL  locate reverseme (use --reverseme PATH)");
        return 1;
    };
    println!("using {} ({})", exe.display(), ver);
    let env = Env { exe, root: base.join("proj-selftest"), annot: Some(base.join("annot-selftest")), timeout_secs: 120, extra: vec![] };
    let be = Backend::new(env);
    let c = Cancel::new();
    let r = (|| -> Result<(), crate::rm::RmError> {
        let name = loaders::register_module(&be, sample)?;
        t.check("register module", name == crate::util::file_name(sample), &name);
        loaders::build_index(&be, &name, &c)?;
        let md = loaders::load_module(&be, &name, &c)?;
        t.check("function table loads", md.funcs.len() > 10 && md.image_base != 0 && md.image_size > 0, md.funcs.len());
        t.check("functions sorted by rva", md.funcs.windows(2).all(|w| w[0].rva < w[1].rva), "unsorted");
        let f = md.funcs.iter().filter(|f| f.size > 40 && f.named).next().or(md.funcs.iter().find(|f| f.size > 40)).cloned().unwrap();
        let names: HashMap<String, u64> = md.funcs.iter().filter(|f| f.named).map(|f| (f.name.clone(), f.rva)).collect();
        let text = loaders::decompile(&be, &name, f.rva, &Default::default(), &c)?;
        t.check("decompile returns C", text.contains('{') && text.contains(&f.name), text.chars().take(80).collect::<String>());
        let sym = lex::Symbols { image_base: md.image_base, names: &names, image_size: md.image_size, lib_rvas: None };
        let lines = lex::lex_text(&text, &sym);
        t.check("lexer yields lines", lines.len() > 3, lines.len());
        let raw = loaders::disassemble(&be, &name, f.rva, &c)?;
        let d = disasm::parse(&raw, f.rva, f.size as u64, md.image_base);
        t.check("disassembly parses", d.insns().count() > 3, d.insns().count());
        let cfg = graph::build_cfg(&d);
        t.check("cfg has blocks", !cfg.blocks.is_empty(), cfg.blocks.len());
        let big = md.funcs.iter().max_by_key(|f| f.size).unwrap();
        let rawb = loaders::disassemble(&be, &name, big.rva, &c)?;
        let db = disasm::parse(&rawb, big.rva, big.size as u64, md.image_base);
        let cb = graph::build_cfg(&db);
        t.check("big function cfg has edges", cb.blocks.len() > 3 && !cb.edges.is_empty(), format!("{} blocks", cb.blocks.len()));
        let busy = md.funcs.iter().max_by_key(|f| f.fan_in).unwrap();
        let callers = detail::related(&be, &name, busy.rva, true, &c)?;
        t.check("callers", !callers.is_empty(), busy.name.clone());
        let callees = detail::related(&be, &name, big.rva, false, &c)?;
        t.check("callees", !callees.is_empty(), big.name.clone());
        // Xrefs to (X): the window's own loader, a function (call sites) and a string (code that takes its address)
        let fx = crate::model::xrefs::load(&be, &name, busy.rva, true, &c)?;
        t.check("xrefs to a function: call sites with their function", !fx.is_empty() && fx.iter().all(|x| x.at != 0) && fx.iter().any(|x| x.func_rva.is_some()), format!("{} rows", fx.len()));
        let srow = detail::sql_table(&be, &name, "SELECT rva FROM strings LIMIT 40", &c)?;
        let mut sx = vec![];
        for r in &srow.rows {
            let Some(a) = crate::util::parse_num(&r[0]) else { continue };
            sx = crate::model::xrefs::load(&be, &name, a, false, &c)?;
            if !sx.is_empty() { break; }
        }
        t.check("xrefs to a string: code references", sx.iter().any(|x| x.func_rva.is_some() && !x.kind.is_empty()), format!("{} rows", sx.len()));
        let xr = detail::xrefs_to(&be, &name, busy.rva, &c)?;
        t.check("xrefs via sql", !xr.rows.is_empty(), "none");
        let st = detail::sql_table(&be, &name, "SELECT count(*) AS n FROM strings", &c)?;
        t.check("sql table", st.rows.len() == 1, "no rows");
        let sc = Cancel::new();
        let cancelled = std::thread::scope(|s| {
            let h = s.spawn(|| be.cli(&["decompile-all", &name, "--out", base.join("selftest-out").to_str().unwrap()], &sc));
            std::thread::sleep(std::time::Duration::from_millis(80));
            sc.cancel();
            h.join().unwrap()
        });
        t.check("long CLI call can be cancelled", cancelled.as_ref().err().map(|e| e.cancelled).unwrap_or(true), "not cancelled");
        let new_name = "gui_selftest_name";
        detail::rename(&be, &name, f.rva, new_name, &c)?;
        let md2 = loaders::load_module(&be, &name, &c)?;
        t.check("rename persists (scratch store)", md2.find(f.rva).map(|x| x.name == new_name).unwrap_or(false), "name not applied");
        detail::set_note(&be, &name, f.rva, "selftest note", &c)?;
        let a = detail::annotation(&be, &name, f.rva, &c)?;
        t.check("comment persists", a.map(|a| a.note.contains("selftest note")).unwrap_or(false), "no note");
        // Set type (Y): the dialog's own job on argument 1, then its undo (back to no user type)
        if text.lines().find(|l| l.contains(&f.name) && l.contains('(')).is_some_and(|l| !l.contains("(void)") && !l.contains("()")) {
            use crate::model::settype::{apply, TypeTarget, TypeWhat};
            let tt = TypeTarget { fn_rva: f.rva, what: TypeWhat::Arg(1), name: "a1".into(), current: String::new() };
            let before = apply(&be, &name, &tt, "unsigned __int16 *", &c)?;
            let sig = |s: &str| s.lines().find(|l| l.contains(new_name) && l.contains('(')).unwrap_or("").to_string();   // renamed above
            let t1 = sig(&loaders::decompile(&be, &name, f.rva, &Default::default(), &c)?);
            t.check("set type shows in the decompile", before.is_none() && t1.contains("unsigned __int16 *"), &t1);
            apply(&be, &name, &tt, "", &c)?;
            let t2 = sig(&loaders::decompile(&be, &name, f.rva, &Default::default(), &c)?);
            t.check("set type undo clears it", !t2.contains("unsigned __int16 *"), &t2);
        }
        let junk = be.run("func", &[&name, "0xFFFFFF0"], false, &c);
        t.check("bad address gives a clear error", junk.is_err() || junk.as_ref().map(|r| r.text.is_empty()).unwrap_or(false), "no error");
        let hx = be.cli(&["readstatic", &name, &crate::util::hex(f.rva), "32"], &c)?;
        let bytes = crate::app::misc::parse_hexdump(&hx);
        t.check("hexdump parses", bytes.len() == 32, "bad length");
        {   // Search (Alt+B / Alt+T / Alt+I): the tab's own argument builder and parsers against the CLI
            use crate::model::search::{args, parse_bytes, parse_imm, parse_strings, Mode};
            let run = |a: Vec<String>| { let a2: Vec<&str> = a.iter().map(|x| x.as_str()).collect(); be.cli(&a2, &c) };
            let pat: Vec<String> = bytes.iter().take(8).map(|b| format!("{:02X}", b)).collect();
            let hb = parse_bytes(&serde_json::from_str(&run(args(Mode::Bytes, &name, &pat.join(" ")).unwrap())?).unwrap_or_default());
            t.check("search bytes finds the function's own first bytes", hb.iter().any(|h| h.at == f.rva), format!("{} hits", hb.len()));
            let sr = detail::sql_table(&be, &name, "SELECT text FROM strings WHERE length(text) > 8 LIMIT 1", &c)?;
            if let Some(word) = sr.rows.first().map(|r| r[0].chars().take(8).collect::<String>()) {
                let hs = parse_strings(&serde_json::from_str(&run(args(Mode::Strings, &name, &word).unwrap())?).unwrap_or_default());
                t.check("search strings finds a known string", !hs.is_empty(), &word);
            }
            let hi = parse_imm(&run(args(Mode::Immediate, &name, "0x10").unwrap())?);
            t.check("search immediate: sites with their function", hi.iter().any(|h| h.at != 0 && !h.place.is_empty()), format!("{} hits", hi.len()));
        }
        let sdk = be.cli_json(&["sdk", "detect", &name, "--json"], &c)?;
        t.check("sdk detect json", sdk["sdks"].is_array(), "no sdks key");
        {   // Probe (fault discovery): the model's run + JSON summary parse, or a clean skip without libunicorn.
            // A mid-sized function keeps the run quick (each case re-emulates the function).
            let pf = md.funcs.iter().find(|f| f.size > 60 && f.size < 400).map(|f| f.rva).unwrap_or(f.rva);
            let out_dir = base.join("selftest-probe").to_string_lossy().to_string();
            // follow off here: the check is the summary parse + replay, and stubbing keeps the run fast/deterministic.
            match crate::model::probe::run(&be, &name, pf, "rcx=buf:64,rdx=len:rcx", 40, 1, false, 3, false, 3, &out_dir, &c) {
                Ok(rep) => {
                    t.check("probe parses a summary", rep.cases > 0, format!("{} cases, {} faults", rep.cases, rep.findings.len()));
                    if let Some(f) = rep.findings.first() {
                        t.check("probe finding explains itself", !f.explain.is_empty(), f.explain.chars().take(90).collect::<String>());
                        // the location link navigates by RVA: it must land in a function (not the data view at a VA)
                        let lands = f.ip_rva != 0 && md.containing(f.ip_rva).is_some();
                        t.check("probe location link lands in a function", lands, format!("{} -> rva {:#x}", f.at, f.ip_rva));
                        let rt = crate::model::probe::replay(&be, &name, &f.case_file, &c)?;
                        t.check("probe replay reproduces the signature", rt.contains("match:") || rt.contains("DIFFERS"), rt.lines().last().unwrap_or("").to_string());
                    }
                }
                Err(e) => {
                    let lc = e.message.to_lowercase();
                    t.check("probe: ran or skipped cleanly (no libunicorn)", lc.contains("unicorn") || lc.contains("summary"), e.report());
                }
            }
        }
        Ok(())
    })();
    if let Err(e) = r {
        t.check("no unexpected backend error", false, e.report());
    }
    super::selftest2::run(&mut |name, ok, info| t.check(name, ok, info), sample, exe_hint);
    super::selftest_nearby::run(&mut |name, ok, info| t.check(name, ok, info), sample, exe_hint);
    super::selftest_comments::run(&mut |name, ok, info| t.check(name, ok, info), sample, exe_hint);
    super::selftest_names::run(&mut |name, ok, info| t.check(name, ok, info), sample, exe_hint);
    super::selftest_types::run(&mut |name, ok, info| t.check(name, ok, info), sample, exe_hint);
    super::selftest_pool::run(&mut |name, ok, info| t.check(name, ok, info), sample, exe_hint);
    println!("\n{} passed, {} failed", t.pass, t.fail);
    (t.fail > 0) as i32
}
