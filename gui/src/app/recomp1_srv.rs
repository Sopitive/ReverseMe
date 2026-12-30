//! A warm `reverseme recomp1 <module> --serve` process for one-function rechecks.
//!
//! A one-shot `recomp1 --behave` spends most of its time warming up: it analyses the original function's callees
//! (seconds per function) before the behaviour check can run, and throws that away on exit. The server keeps the module
//! and that analysis loaded, so a recheck of a function seen before takes about a second, and a new one a little more.
//!
//! Protocol (src/Cli.cpp): the server prints "\x1eready" when loaded. Each request is one stdin line, the usual recomp1
//! arguments after <module>, tab-separated; its answer is the verb's stdout, closed by "\x1e<exit code>", and its stderr,
//! closed by "\x1e". The server ends when its stdin closes (dropped here, or the GUI exits).
use crate::rm::{Cancel, Env, RmError};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

enum Line {
    Out(String),
    Err(String),
}

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<Line>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stdin.take();   // EOF: the server returns
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

/// Idle servers by (reverseme binary, module). A request takes its server out for its duration, so two rechecks at once
/// each get one (the second starts its own) and never interleave on one pipe.
fn pool() -> &'static Mutex<HashMap<(PathBuf, String), Server>> {
    static P: OnceLock<Mutex<HashMap<(PathBuf, String), Server>>> = OnceLock::new();
    P.get_or_init(Default::default)
}

const MARK: char = '\u{1e}';

fn start(env: &Env, module: &str, ver: &str, cancel: &Cancel) -> Result<Server, RmError> {
    let shown = format!("reverseme recomp1 {module} --serve");
    let mut cmd = Command::new(&env.exe);
    cmd.args(["recomp1", module, "--serve"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if !ver.is_empty() { cmd.env("RM_MSVC_VER", ver); }
    crate::rm::proc::configure(&mut cmd, env);
    let mut child = cmd.spawn().map_err(|e| RmError::new(&shown, format!("could not start reverseme: {e}")))?;
    let stdin = child.stdin.take();
    let (tx, rx) = channel();
    let (so, se) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let t2 = tx.clone();
    std::thread::spawn(move || for l in BufReader::new(so).lines().map_while(Result::ok) { if tx.send(Line::Out(l)).is_err() { break; } });
    std::thread::spawn(move || for l in BufReader::new(se).lines().map_while(Result::ok) { if t2.send(Line::Err(l)).is_err() { break; } });
    let mut s = Server { child, stdin, rx };
    let t0 = Instant::now();
    let mut err = Vec::new();
    loop {
        if cancel.is_cancelled() { return Err(RmError::cancelled(&shown)); }
        match s.rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Line::Out(l)) if l.starts_with(MARK) && l[MARK.len_utf8()..].trim() == "ready" => return Ok(s),
            Ok(Line::Out(_)) => {}
            Ok(Line::Err(l)) => err.push(l),
            Err(RecvTimeoutError::Timeout) if t0.elapsed() > Duration::from_secs(300) => return Err(RmError::new(&shown, "did not start within 5 minutes")),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                let why = err.iter().rev().find(|l| l.contains("ERROR")).or(err.last()).cloned().unwrap_or_else(|| "exited at start".into());
                return Err(RmError::new(&shown, why).with_detail(err.join("\n")));
            }
        }
    }
}

/// What one request printed.
pub struct Reply {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

/// Run `recomp1 <module> <args...>` on a warm server (started on first use). An error means the server could not be
/// started or died mid-request: the caller can fall back to a one-shot run. `ver`: the toolset ("" = the tree's own).
pub fn call(env: &Env, module: &str, ver: &str, args: &[String], cancel: &Cancel, timeout: Duration) -> Result<Reply, RmError> {
    let key = (env.exe.clone(), format!("{module}\t{ver}"));
    let shown = format!("reverseme recomp1 {module} {}", args.join(" "));
    if args.iter().any(|a| a.contains('\t') || a.contains('\n')) {
        return Err(RmError::new(&shown, "an argument holds a tab or a newline"));
    }
    let taken = pool().lock().unwrap().remove(&key);
    let mut s = match taken { Some(s) => s, None => start(env, module, ver, cancel)? };
    while s.rx.try_recv().is_ok() {}   // nothing left over from an earlier request
    let line = args.join("\t") + "\n";
    s.stdin.as_mut().unwrap().write_all(line.as_bytes()).and_then(|_| s.stdin.as_mut().unwrap().flush())
        .map_err(|e| RmError::new(&shown, format!("the recheck server stopped: {e}")))?;
    let (mut out, mut err) = (String::new(), String::new());
    let (mut code, mut err_done) = (None, false);
    let t0 = Instant::now();
    while code.is_none() || !err_done {
        if cancel.is_cancelled() { return Err(RmError::cancelled(&shown)); }   // (dropping s ends that server)
        // the exit code comes last on stdout; stderr's end mark can trail it a moment through the other pipe
        let wait = if code.is_some() { Duration::from_millis(500) } else { Duration::from_millis(100) };
        match s.rx.recv_timeout(wait) {
            Ok(Line::Out(l)) if l.starts_with(MARK) => code = Some(l[MARK.len_utf8()..].trim().parse::<i32>().unwrap_or(-1)),
            Ok(Line::Out(l)) => { out.push_str(&l); out.push('\n'); }
            Ok(Line::Err(l)) if l.starts_with(MARK) => err_done = true,
            Ok(Line::Err(l)) => { err.push_str(&l); err.push('\n'); }
            Err(RecvTimeoutError::Timeout) if code.is_some() => break,
            Err(RecvTimeoutError::Timeout) if t0.elapsed() > timeout => return Err(RmError::new(&shown, format!("timed out after {}s", timeout.as_secs()))),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err(RmError::new(&shown, "the recheck server exited mid-request").with_detail(err)),
        }
    }
    pool().lock().unwrap().insert(key, s);   // (an idle one from a concurrent request is replaced and dropped)
    Ok(Reply { stdout: out, stderr: err, code: code.unwrap_or(-1) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RM_BIN=<reverseme> RM_ROOT=<project root> RM_SRV_TREE=<emit folder> RM_SRV_VAS=0x..,0x.. RM_SRV_MODULE=<m>
    /// cargo test recomp1_server_end_to_end -- --ignored --nocapture
    #[test]
    #[ignore]
    fn recomp1_server_end_to_end() {
        let v = |k: &str| std::env::var(k).unwrap();
        let env = Env { exe: v("RM_BIN").into(), root: v("RM_ROOT").into(), annot: None, timeout_secs: 300, extra: vec![] };
        let c = Cancel::new();
        for va in v("RM_SRV_VAS").split(',') {
            let t = Instant::now();
            let args: Vec<String> = [v("RM_SRV_TREE").as_str(), va, "--behave", "--json"].iter().map(|s| s.to_string()).collect();
            let r = call(&env, &v("RM_SRV_MODULE"), "", &args, &c, Duration::from_secs(300)).unwrap();
            let rc = crate::app::autovar::parse_recheck(&r.stdout).unwrap();
            eprintln!("{va}: code {} {} edits {} behave {} in {:?}", r.code, rc.verdict, rc.edits, rc.behave, t.elapsed());
            assert!(r.stderr.lines().all(|l| !l.starts_with(MARK)));
        }
        // a bad request answers with an error, and the server stays usable
        let bad: Vec<String> = vec![v("RM_SRV_TREE"), "0x1".into(), "--json".into()];
        let r = call(&env, &v("RM_SRV_MODULE"), "", &bad, &c, Duration::from_secs(60)).unwrap();
        eprintln!("bad request: code {} stderr {:?}", r.code, r.stderr.trim());
        assert_ne!(r.code, 0);
        assert_eq!(pool().lock().unwrap().len(), 1);
    }
}
