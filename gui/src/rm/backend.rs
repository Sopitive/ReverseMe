//! The backend: one warm MCP server plus on-demand CLI calls, both cancellable.
use super::error::RmError;
use super::mcp::{Mcp, Reply};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);
impl Cancel {
    pub fn new() -> Cancel {
        Cancel::default()
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Everything a child process needs to know; built from visible settings only.
#[derive(Clone, Debug)]
pub struct Env {
    pub exe: PathBuf,
    pub root: PathBuf,
    pub annot: Option<PathBuf>,
    pub timeout_secs: u64,
    /// Environment for every backend process: the external tools some verbs drive (Settings > External tools):
    /// REVERSEME_GHIDRA_HOME (Ghidra import), REVERSEME_IDADIR + REVERSEME_IDA_PYTHON (the idalib importer).
    pub extra: Vec<(String, String)>,
}

/// How long a request waits for the warm process before it gets a process of its own.
const WARM_WAIT: Duration = Duration::from_millis(400);
/// For a request that says `--quick`: what is before it in line is as short, or the file is being read, which a process of its own would
/// have to do too. (Windows has no quick versions: there the one before it may take long.)
const QUICK_WAIT: Duration = if cfg!(windows) { WARM_WAIT } else { Duration::from_secs(8) };

fn lock_within<'a, T>(m: &'a Mutex<T>, wait: Duration, cancel: &Cancel) -> Option<std::sync::MutexGuard<'a, T>> {
    let end = std::time::Instant::now() + wait;
    loop {
        match m.try_lock() {
            Ok(g) => return Some(g),
            Err(std::sync::TryLockError::Poisoned(p)) => return Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
        if cancel.is_cancelled() || std::time::Instant::now() >= end { return None; }
        std::thread::sleep(Duration::from_millis(5));
    }
}

impl Env {
    /// The folder names and notes are kept in.
    pub fn store_dir(&self) -> PathBuf { self.annot.clone().unwrap_or_else(|| self.root.join(".reverseme").join("annotations")) }
}

pub struct Backend {
    pub env: Env,
    mcp: Mutex<Option<Arc<Mcp>>>,
    warm: Mutex<Option<super::warm::Warm>>,
}

impl Backend {
    pub fn new(env: Env) -> Arc<Backend> {
        std::fs::create_dir_all(env.root.join(".reverseme")).ok();
        if let Some(a) = &env.annot {
            std::fs::create_dir_all(a).ok();
        }
        Arc::new(Backend { env, mcp: Mutex::new(None), warm: Mutex::new(None) })
    }

    /// Run one verb through the persistent warm `repl` process (analysis / names / type DB stay loaded),
    /// returning the command's full output text. The first call per session pays the load; the rest are
    /// near-instant. A broken warm process is dropped so the next call respawns it. Callers that can also
    /// work off the MCP path should fall back to it on Err. `args` are the verb's arguments
    /// (module, target, flags), joined into one repl line; one with whitespace or a quote is double-quoted (the repl
    /// tokenizer, src/Script.h, reads "..." with \" inside) -- a module path like `C:\Program Files\x.dll` used to
    /// split into two words, fail here, and fall back to MCP.
    pub fn warm_text(&self, verb: &str, args: &[&str], cancel: &Cancel) -> Result<String, RmError> {
        let mut line = String::from(verb);
        for a in args {
            line.push(' ');
            if a.is_empty() || a.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'') {
                line.push('"'); line.push_str(&a.replace('"', "\\\"")); line.push('"');
            } else { line.push_str(a); }
        }
        // one command at a time: a function that takes long must not hold up every other one (nor its own assembly)
        let Some(mut g) = lock_within(&self.warm, if args.contains(&"--quick") { QUICK_WAIT } else { WARM_WAIT }, cancel) else { return Err(RmError::new(&line, "the warm backend is busy")) };
        if g.as_mut().map_or(true, |w| !w.alive()) {
            *g = Some(super::warm::Warm::start(&self.env)?);
        }
        match g.as_mut().unwrap().run(&line, cancel) {
            Ok(t) => Ok(t),
            Err(e) => { *g = None; Err(e) }   // drop (kills) the broken process; next call starts a fresh one
        }
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.env.timeout_secs.max(5))
    }

    /// The warm server, started on first use and restarted if it died.
    pub fn server(&self) -> Result<Arc<Mcp>, RmError> {
        let mut g = self.mcp.lock().unwrap();
        if let Some(m) = g.as_ref() {
            if m.is_alive() {
                return Ok(m.clone());
            }
        }
        let m = Arc::new(Mcp::start(&self.env, true)?);
        *g = Some(m.clone());
        Ok(m)
    }

    pub fn server_log(&self) -> Vec<String> {
        self.mcp.lock().unwrap().as_ref().map(|m| m.log.lock().unwrap().clone()).unwrap_or_default()
    }

    /// Drop the warm repl so the next hot call respawns it. Called after anything that writes the shared
    /// annotation store (rename, note, tag/untag, import), because the warm process caches names / types in
    /// memory and would otherwise keep showing the pre-write state.
    pub fn invalidate_warm(&self) {
        *self.warm.lock().unwrap() = None;
    }

    pub fn tool(&self, name: &str, args: Value, cancel: &Cancel) -> Result<Reply, RmError> {
        let r = self.server()?.call(name, args, cancel, self.timeout());
        if r.is_ok() && (name == "names_set" || name == "tag" || name == "untag") {
            self.invalidate_warm();
        }
        r
    }

    /// Tool call returning JSON (structured content, or parsed text).
    pub fn tool_json(&self, name: &str, args: Value, cancel: &Cancel) -> Result<Value, RmError> {
        let r = self.tool(name, args, cancel)?;
        to_json(name, r)
    }

    /// Any verb through the generic `run` tool; `json` asks for `--json`.
    pub fn run(&self, verb: &str, args: &[&str], json: bool, cancel: &Cancel) -> Result<Reply, RmError> {
        self.run_at(verb, args, json, 0, false, cancel)
    }

    // `prio`: the request the user is waiting on (the open function's decompile) -- the MCP server lets
    // it bypass its concurrency limit so it never queues behind background work (overview, warming).
    fn run_at(&self, verb: &str, args: &[&str], json: bool, offset: i64, prio: bool, cancel: &Cancel) -> Result<Reply, RmError> {
        let mut a: Vec<Value> = args.iter().map(|s| json!(s)).collect();
        if json {
            a.push(json!("--json"));
        }
        let r = self.server()?.call("run", json!({"verb": verb, "args": a, "json": json, "limit": 5000, "offset": offset, "priority": prio}), cancel, self.timeout());
        if r.is_ok() && matches!(verb, "tag" | "untag" | "label" | "rename") {
            self.invalidate_warm();   // a store write through the generic run tool
        }
        r
    }

    /// Like `run`, but follows `next_offset` until the whole output is assembled
    /// instead of silently returning only the first ~5000-line page -- a large
    /// function's decompiled C or raw disassembly easily exceeds that (one real
    /// function needed 14 pages for 6,894 lines). Capped at 500 pages (~2.5M
    /// lines) as a safety net against a malformed/looping server response, not
    /// because any real function is expected to get near it.
    pub fn run_full_text(&self, verb: &str, args: &[&str], cancel: &Cancel) -> Result<String, RmError> {
        self.run_full_text_p(verb, args, false, cancel)
    }

    /// Like `run_full_text`, but flags the request as high-priority: the foreground decompile the user
    /// is staring at, which the MCP server runs ahead of background work (overview / summary warming).
    pub fn run_full_text_prio(&self, verb: &str, args: &[&str], cancel: &Cancel) -> Result<String, RmError> {
        self.run_full_text_p(verb, args, true, cancel)
    }

    fn run_full_text_p(&self, verb: &str, args: &[&str], prio: bool, cancel: &Cancel) -> Result<String, RmError> {
        let mut text = String::new();
        let mut offset = 0i64;
        for _ in 0..500 {
            if cancel.is_cancelled() {
                break;
            }
            let r = self.run_at(verb, args, false, offset, prio, cancel)?;
            text.push_str(&r.text);
            match r.next_offset {
                Some(next) => offset = next,
                None => break,
            }
        }
        Ok(text)
    }

    pub fn run_json(&self, verb: &str, args: &[&str], cancel: &Cancel) -> Result<Value, RmError> {
        let r = self.run(verb, args, true, cancel)?;
        to_json(verb, r)
    }

    /// A direct CLI call (no output paging): for bulk tables.
    /// A read-only CLI call allowed to run `secs` (a one-time build that can take minutes: `types <m> extract`).
    pub fn cli_long(&self, args: &[&str], cancel: &Cancel, secs: u64) -> Result<String, RmError> {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        super::proc::run(&self.env, &a, cancel, Duration::from_secs(secs.max(5))).map(|o| o.stdout)
    }

    pub fn cli(&self, args: &[&str], cancel: &Cancel) -> Result<String, RmError> {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let r = super::proc::run(&self.env, &a, cancel, self.timeout()).map(|o| o.stdout);
        // store writes through the CLI drop the warm process so renames / types / names show next decompile.
        let mutator = args.first().is_some_and(|v| *v == "localname")
            || (args.first().is_some_and(|v| *v == "types") && args.get(2).is_some_and(|s| s.starts_with("set-") || *s == "unset" || *s == "apply" || *s == "import"))
            || (args.first().is_some_and(|v| *v == "import" || *v == "names") && args.iter().any(|a| *a == "import" || *a == "import-map"))
            || (args.first().is_some_and(|v| *v == "builddiff" || *v == "bdiff") && args.iter().any(|a| *a == "--port"))
            || (args.first().is_some_and(|v| *v == "pool") && args.iter().any(|a| *a == "--apply" || *a == "clear"))
            || (args.first().is_some_and(|v| *v == "go") && args.iter().any(|a| *a == "--apply"));
        if r.is_ok() && mutator {
            // both long-lived backends read the store once: the warm repl AND the MCP fallback (an import's names /
            // types would otherwise show on the warm path and vanish whenever a call falls back to MCP)
            self.invalidate_warm();
            *self.mcp.lock().unwrap() = None;
        }
        r
    }

    /// A direct CLI call whose exit code is part of the answer (e.g. `symeq`: 0 equivalent, 7 divergent,
    /// 8 inconclusive): stdout and the code, never an error for a non-zero exit. Read-only verbs only.
    pub fn cli_status(&self, args: &[&str], cancel: &Cancel) -> Result<(String, i32), RmError> {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        super::proc::run_code(&self.env, &a, cancel, self.timeout(), true).map(|(o, c)| (o.stdout, c))
    }

    /// stdout, stderr and the exit code, whatever the code is (`team ...`: the message to show is on stderr).
    pub fn cli_status_err(&self, args: &[&str], cancel: &Cancel) -> Result<(String, String, i32), RmError> {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        super::proc::run_code(&self.env, &a, cancel, self.timeout().max(Duration::from_secs(60)), true).map(|(o, c)| (o.stdout, o.stderr, c))
    }

    /// A CLI call that reads `input` from its standard input (`ai key`).
    pub fn cli_input(&self, args: &[&str], input: &str, cancel: &Cancel) -> Result<String, RmError> {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        super::proc::run_input(&self.env, &a, Some(input), cancel, self.timeout(), false).map(|(o, _)| o.stdout)
    }

    pub fn cli_json(&self, args: &[&str], cancel: &Cancel) -> Result<Value, RmError> {
        let out = self.cli(args, cancel)?;
        parse_json(&format!("reverseme {}", args.join(" ")), &out)
    }

    pub fn sql(&self, module: &str, query: &str, cancel: &Cancel) -> Result<Vec<Value>, RmError> {
        let v = self.cli_json(&["sql", module, query, "--json"], cancel)?;
        Ok(rows_of(v))
    }
}

pub fn rows_of(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a,
        Value::Object(mut o) => match o.remove("rows") {
            Some(Value::Array(a)) => a,
            _ => vec![],
        },
        _ => vec![],
    }
}

fn to_json(what: &str, r: Reply) -> Result<Value, RmError> {
    match r.json {
        Some(v) => Ok(v),
        None => parse_json(what, &r.text),
    }
}

pub fn parse_json(what: &str, text: &str) -> Result<Value, RmError> {
    let start = text.find(|c| c == '{' || c == '[').unwrap_or(0);
    serde_json::from_str(&text[start..]).map_err(|e| RmError::new(what, format!("unexpected output (not JSON): {e}")).with_detail(text.chars().take(2000).collect::<String>()))
}

#[cfg(test)]
mod lock_tests {
    use super::*;

    #[test]
    fn a_busy_engine_is_not_waited_for() {
        let m = Mutex::new(1);
        assert!(lock_within(&m, WARM_WAIT, &Cancel::new()).is_some());
        let held = m.lock().unwrap();
        let t = std::time::Instant::now();
        std::thread::scope(|s| { s.spawn(|| assert!(lock_within(&m, Duration::from_millis(50), &Cancel::new()).is_none())); });
        assert!(t.elapsed() >= Duration::from_millis(50) && t.elapsed() < Duration::from_secs(5));
        // one that is free again in time is taken
        std::thread::scope(|s| {
            let h = s.spawn(|| lock_within(&m, Duration::from_secs(20), &Cancel::new()).is_some());
            std::thread::sleep(Duration::from_millis(30));
            drop(held);
            assert!(h.join().unwrap());
        });
    }
}
