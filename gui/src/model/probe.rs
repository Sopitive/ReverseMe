//! `probe` (docs/PROBE.md): run automatic input exploration / fault discovery for one function and
//! parse the findings. The CLI verb does the work; this parses its `--json` summary object.
use crate::rm::{Backend, Cancel, RmError};
use crate::util::hex;
use serde_json::Value;

/// One distinct fault the probe found.
#[derive(Clone, Debug, Default)]
pub struct Finding {
    pub signature: String,
    pub kind: String,
    pub region: String,
    pub at: String,
    pub fault_addr: String,
    pub ip: String,
    pub hits: u64,
    pub shrink_before: u64,
    pub shrink_after: u64,
    /// case-NNNN.json under `out_dir`.
    pub case_file: String,
    /// The faulting instruction's RVA (what navigation takes) and its text.
    pub ip_rva: u64,
    pub insn: String,
    /// "read" / "write" and the bytes accessed.
    pub access: String,
    pub size: u64,
    /// The memory operand's base register and its value at the fault ("rcx", "0x0").
    pub base_reg: String,
    pub base: String,
    /// Where the bad pointer came from ("the 8 bytes at rcx+0x10 of the input buffer"), or empty.
    pub origin: String,
    /// A plain-English explanation of the fault.
    pub explain: String,
    /// The followed calls from the probed function down to the fault.
    pub chain: Vec<ChainStep>,
}

/// One followed call on the way to a fault: the call instruction and what it called.
#[derive(Clone, Debug, Default)]
pub struct ChainStep {
    pub rva: u64,
    pub at: String,
    pub to: String,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub module: String,
    pub name: String,
    pub cases: u64,
    pub retained: u64,
    pub new_insns: u64,
    pub unsupported: u64,
    pub findings: Vec<Finding>,
    pub out_dir: String,
}

/// Run `reverseme probe <module> <fn> --json` and parse its final summary object.
/// `out_dir` is passed as --out so the GUI knows where the case files land (for replay).
pub fn run(
    be: &Backend,
    module: &str,
    rva: u64,
    args_spec: &str,
    cases: u32,
    seed: u64,
    follow: bool,
    follow_depth: u32,
    chase: bool,
    chase_depth: u32,
    out_dir: &str,
    cancel: &Cancel,
) -> Result<Report, RmError> {
    let t = hex(rva);
    let cases_s = cases.to_string();
    let seed_s = seed.to_string();
    let depth_s = follow_depth.to_string();
    let cdepth_s = chase_depth.to_string();
    let mut argv: Vec<&str> = vec![module, &t, "--cases", &cases_s, "--seed", &seed_s, "--out", out_dir];
    if follow {
        argv.push("--follow-depth");
        argv.push(&depth_s);
    } else {
        argv.push("--no-follow");
    }
    if chase {
        argv.push("--chase-depth");
        argv.push(&cdepth_s);
    } else {
        argv.push("--no-chase");
    }
    if !args_spec.trim().is_empty() {
        argv.push("--args");
        argv.push(args_spec.trim());
    }
    argv.push("--json");
    let text = be.run_full_text("probe", &argv, cancel)?;

    // the summary object is the last JSON line with "summary":true; per-case lines precede it
    let mut summary: Option<Value> = None;
    for line in text.lines().rev() {
        let l = line.trim();
        if l.is_empty() || !l.starts_with('{') {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(l) {
            if v.get("summary").and_then(|x| x.as_bool()).unwrap_or(false) {
                summary = Some(v);
                break;
            }
        }
    }
    let Some(v) = summary else {
        // no summary: surface what the verb said (e.g. no libunicorn, analyze failed)
        let msg = text.lines().find(|l| l.contains("ERROR") || l.to_lowercase().contains("unicorn")).unwrap_or("probe produced no summary");
        return Err(RmError::new("probe", msg));
    };

    let u = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let mut rep = Report {
        module: v["module"].as_str().unwrap_or(module).to_string(),
        name: v["name"].as_str().unwrap_or("").to_string(),
        cases: u("cases"),
        retained: u("retained"),
        new_insns: u("new_insns"),
        unsupported: u("unsupported"),
        out_dir: out_dir.to_string(),
        findings: vec![],
    };
    if let Some(arr) = v["faults"].as_array() {
        for (i, f) in arr.iter().enumerate() {
            let sh = &f["shrink"];
            rep.findings.push(Finding {
                signature: f["signature"].as_str().unwrap_or("").to_string(),
                kind: f["kind"].as_str().unwrap_or("").to_string(),
                region: f["region"].as_str().unwrap_or("").to_string(),
                at: f["at"].as_str().unwrap_or("").to_string(),
                fault_addr: f["fault_addr"].as_str().unwrap_or("").to_string(),
                ip: f["ip"].as_str().unwrap_or("").to_string(),
                hits: f["hits"].as_u64().unwrap_or(0),
                shrink_before: sh["before"].as_u64().unwrap_or(0),
                shrink_after: sh["after"].as_u64().unwrap_or(0),
                case_file: f["case_file"].as_str().map(|x| x.to_string()).unwrap_or_else(|| format!("{}/case-{:04}.json", out_dir, i + 1)),
                ip_rva: parse_hex(f["ip_rva"].as_str().unwrap_or("0")),
                insn: f["insn"].as_str().unwrap_or("").to_string(),
                access: f["access"].as_str().unwrap_or("").to_string(),
                size: f["size"].as_u64().unwrap_or(0),
                base_reg: f["base_reg"].as_str().unwrap_or("").to_string(),
                base: f["base"].as_str().unwrap_or("").to_string(),
                origin: f["origin"].as_str().unwrap_or("").to_string(),
                explain: f["explain"].as_str().unwrap_or("").to_string(),
                chain: f["chain"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|c| ChainStep {
                                rva: parse_hex(c["rva"].as_str().unwrap_or("0")),
                                at: c["at"].as_str().unwrap_or("").to_string(),
                                to: c["to"].as_str().unwrap_or("").to_string(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            });
        }
    }
    Ok(rep)
}

fn parse_hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim().trim_start_matches("0x").trim_start_matches("0X"), 16).unwrap_or(0)
}

/// One function's row in a batch run.
#[derive(Clone, Debug, Default)]
pub struct BatchRow {
    pub rva: String,
    pub name: String,
    pub size: u64,
    pub findings: u64,
    pub top: String,
    pub top_at: String,
    pub top_explain: String,
    pub error: String,
}

#[derive(Clone, Debug, Default)]
pub struct BatchReport {
    pub module: String,
    pub functions: u64,
    pub with_faults: u64,
    pub total_faults: u64,
    pub rows: Vec<BatchRow>,
}

/// Run `reverseme probe <module> --batch --json` over a whole module (filtered) and parse the summary.
#[allow(clippy::too_many_arguments)]
pub fn batch(
    be: &Backend,
    module: &str,
    filter: &str,
    min_size: u32,
    max_size: u32,
    max_fns: u32,
    cases: u32,
    follow_depth: u32,
    cancel: &Cancel,
) -> Result<BatchReport, RmError> {
    let (cs, mn, mx, mf, dp) = (cases.to_string(), min_size.to_string(), max_size.to_string(), max_fns.to_string(), follow_depth.to_string());
    let mut argv: Vec<&str> = vec![module, "--batch", "--cases", &cs, "--max-fns", &mf, "--follow-depth", &dp, "--json"];
    if !filter.trim().is_empty() {
        argv.push("--filter");
        argv.push(filter.trim());
    }
    if min_size > 0 {
        argv.push("--min-size");
        argv.push(&mn);
    }
    if max_size > 0 {
        argv.push("--max-size");
        argv.push(&mx);
    }
    let text = be.run_full_text("probe", &argv, cancel)?;
    let mut summary: Option<Value> = None;
    for line in text.lines().rev() {
        let l = line.trim();
        if l.is_empty() || !l.starts_with('{') {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(l) {
            if v.get("batch").and_then(|x| x.as_bool()).unwrap_or(false) {
                summary = Some(v);
                break;
            }
        }
    }
    let Some(v) = summary else {
        let msg = text.lines().find(|l| l.contains("ERROR") || l.to_lowercase().contains("unicorn")).unwrap_or("probe batch produced no summary");
        return Err(RmError::new("probe", msg));
    };
    let u = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let mut rep = BatchReport {
        module: v["module"].as_str().unwrap_or(module).to_string(),
        functions: u("functions"),
        with_faults: u("with_faults"),
        total_faults: u("total_faults"),
        rows: vec![],
    };
    if let Some(arr) = v["results"].as_array() {
        for r in arr {
            rep.rows.push(BatchRow {
                rva: r["rva"].as_str().unwrap_or("").to_string(),
                name: r["name"].as_str().unwrap_or("").to_string(),
                size: r["size"].as_u64().unwrap_or(0),
                findings: r["findings"].as_u64().unwrap_or(0),
                top: r["top"].as_str().unwrap_or("").to_string(),
                top_at: r["top_at"].as_str().unwrap_or("").to_string(),
                top_explain: r["top_explain"].as_str().unwrap_or("").to_string(),
                error: r["error"].as_str().unwrap_or("").to_string(),
            });
        }
    }
    Ok(rep)
}

/// Replay one stored case; returns the verb's text (contains `match:` or `DIFFERS`).
pub fn replay(be: &Backend, module: &str, case_file: &str, cancel: &Cancel) -> Result<String, RmError> {
    // `probe replay <module> <case.json>` -- a subcommand, so module/case are plain args
    be.run_full_text("probe", &["replay", module, case_file], cancel)
}
