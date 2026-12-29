//! A small, dependency-light MCP (JSON-RPC over stdio) client for `reverseme mcp`.
use super::backend::{Cancel, Env};
use super::error::RmError;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Pending = Arc<Mutex<HashMap<u64, Sender<Value>>>>;

pub struct Mcp {
    stdin: Mutex<ChildStdin>,
    pending: Pending,
    next: AtomicU64,
    child: Mutex<Child>,
    alive: Arc<AtomicBool>,
    pub log: Arc<Mutex<Vec<String>>>,
}

pub struct Reply {
    pub text: String,
    pub json: Option<Value>,
    /// Set when the text was paged and more remains -- the offset a follow-up
    /// call needs to continue from. `Backend::run_full_text` uses this to
    /// assemble a complete decompile/disassembly instead of silently handing
    /// back only the first page of a large function.
    pub next_offset: Option<i64>,
}

impl Mcp {
    pub fn start(env: &Env, allow_write: bool) -> Result<Mcp, RmError> {
        let mut cmd = Command::new(&env.exe);
        cmd.arg("mcp").arg("--root").arg(&env.root).arg("--jobs").arg("4");
        // Interactive decompiles only need a function's near callees' summaries to render it -- NOT a
        // recursive crawl of its whole call tree (which, on a big binary like halo4.dll, is tens of
        // seconds of wasted work and identical output). Bound the summary depth for the GUI's server;
        // this also disables PreWarm and keeps the shallow summaries out of the shared disk cache.
        // Overridable: a REVERSEME_DC_DEPTH set in the environment wins.
        if std::env::var_os("REVERSEME_DC_DEPTH").is_none() {
            cmd.env("REVERSEME_DC_DEPTH", "3");
        }
        if allow_write {
            cmd.arg("--allow-write");
        }
        cmd.arg("--timeout").arg(env.timeout_secs.to_string());
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        super::proc::configure(&mut cmd, env);
        let shown = format!("{} mcp --root {}", env.exe.display(), env.root.display());
        let mut child = cmd.spawn().map_err(|e| RmError::new(&shown, format!("could not start the ReverseMe server: {e}")))?;
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let log = Arc::new(Mutex::new(Vec::new()));
        {
            let (p, a) = (pending.clone(), alive.clone());
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
                    if let Some(id) = v.get("id").and_then(|i| i.as_u64()) {
                        if let Some(tx) = p.lock().unwrap().remove(&id) {
                            tx.send(v).ok();
                        }
                    }
                }
                a.store(false, Ordering::SeqCst);
                p.lock().unwrap().clear(); // wakes every waiter with a disconnect
            });
        }
        {
            let l = log.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    let mut g = l.lock().unwrap();
                    g.push(line);
                    if g.len() > 2000 {
                        g.drain(0..500);
                    }
                }
            });
        }
        let m = Mcp { stdin: Mutex::new(stdin), pending, next: AtomicU64::new(1), child: Mutex::new(child), alive, log };
        let init = json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"reverseme-gui","version":env!("CARGO_PKG_VERSION")}});
        m.request("initialize", init, &Cancel::new(), Duration::from_secs(20))?;
        m.send(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        Ok(m)
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    fn send(&self, v: &Value) {
        let mut s = serde_json::to_string(v).unwrap_or_default();
        s.push('\n');
        if let Ok(mut w) = self.stdin.lock() {
            w.write_all(s.as_bytes()).ok();
            w.flush().ok();
        }
    }

    fn request(&self, method: &str, params: Value, cancel: &Cancel, timeout: Duration) -> Result<Value, RmError> {
        let shown = method.to_string();
        if !self.is_alive() {
            return Err(RmError::new(shown, "the ReverseMe server is not running"));
        }
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = channel();
        self.pending.lock().unwrap().insert(id, tx);
        self.send(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}));
        let start = Instant::now();
        loop {
            match rx.recv_timeout(Duration::from_millis(40)) {
                Ok(v) => return Ok(v),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(RmError::new(shown, "the ReverseMe server stopped unexpectedly"));
                }
                Err(_) => {}
            }
            let why = if cancel.is_cancelled() { Some("cancelled") } else if start.elapsed() > timeout { Some("timed out") } else { None };
            if let Some(w) = why {
                self.pending.lock().unwrap().remove(&id);
                self.send(&json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":id,"reason":w}}));
                return Err(if w == "cancelled" { RmError::cancelled(shown) } else { RmError::new(shown, format!("timed out after {}s", timeout.as_secs())) });
            }
        }
    }

    pub fn call(&self, tool: &str, args: Value, cancel: &Cancel, timeout: Duration) -> Result<Reply, RmError> {
        let shown = format!("mcp tool {} {}", tool, args);
        let mut a = args;
        if let Some(o) = a.as_object_mut() {
            o.entry("timeout_sec").or_insert(json!(timeout.as_secs()));
        }
        let v = self.request("tools/call", json!({"name":tool,"arguments":a}), cancel, timeout + Duration::from_secs(5))
            .map_err(|mut e| { e.command = shown.clone(); e })?;
        if let Some(err) = v.get("error") {
            let m = err.get("message").and_then(|m| m.as_str()).unwrap_or("protocol error");
            return Err(RmError::new(shown, m.to_string()));
        }
        let r = &v["result"];
        let text = r["content"][0]["text"].as_str().unwrap_or("").to_string();
        if r["isError"].as_bool().unwrap_or(false) {
            let first = text.lines().find(|l| !l.starts_with("[ReverseMe]")).unwrap_or("command failed").to_string();
            return Err(RmError::new(shown, first).with_detail(text));
        }
        let next_offset = r["_page"]["next_offset"].as_i64();
        Ok(Reply { text, json: r.get("structuredContent").cloned(), next_offset })
    }

    pub fn stop(&self) {
        if let Ok(mut c) = self.child.lock() {
            c.kill().ok();
            c.wait().ok();
        }
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        self.stop();
    }
}
