//! The connection to `reverseme live-server` (src/live/Server.cpp): one child process, one JSON object per line each
//! way. Calls are short (reads, writes, a scan start / status), so they are made from the UI thread; scans run on the
//! server's threads and are polled with `scan_status`.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

pub struct Client {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: u64,
    pub exe: PathBuf,
}

impl Client {
    pub fn start(exe: PathBuf) -> Result<Client, String> {
        let mut cmd = Command::new(&exe);
        cmd.arg("live-server").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = cmd.spawn().map_err(|e| format!("cannot start {} live-server: {e}", exe.display()))?;
        let stdin = child.stdin.take().ok_or("no stdin")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("no stdout")?);
        let mut c = Client { child, stdin, stdout, next: 0, exe };
        let h = c.call("hello", json!({}))?;
        if h["protocol"].as_u64() != Some(1) { return Err("this reverseme has a different live-server protocol".into()); }
        Ok(c)
    }

    /// One request; Err(message) for a failed command or a dead server.
    pub fn call(&mut self, cmd: &str, args: Value) -> Result<Value, String> {
        let v = self.call_any(cmd, args)?;
        if v["ok"].as_bool() == Some(true) { Ok(v) } else { Err(v["error"].as_str().unwrap_or("failed").to_string()) }
    }

    /// One request, the whole answer whether it succeeded or not (a script's errors by line come with "ok":false);
    /// Err only when the server is gone or answers garbage.
    pub fn call_any(&mut self, cmd: &str, mut args: Value) -> Result<Value, String> {
        self.next += 1;
        args["cmd"] = json!(cmd);
        args["id"] = json!(self.next);
        let line = serde_json::to_string(&args).map_err(|e| e.to_string())? + "\n";
        trace(&format!("app -> {cmd} #{}", self.next));
        self.stdin.write_all(line.as_bytes()).and_then(|_| self.stdin.flush()).map_err(|_| "the live server stopped".to_string())?;
        let mut resp = String::new();
        loop {
            resp.clear();
            if self.stdout.read_line(&mut resp).map_err(|e| e.to_string())? == 0 { return Err("the live server stopped".into()); }
            let v: Value = serde_json::from_str(resp.trim()).map_err(|e| format!("bad answer from the live server: {e}"))?;
            if v["id"].as_u64() != Some(self.next) { trace(&format!("app <- stale #{:?} while waiting for #{}", v["id"], self.next)); continue; }   // a stale answer
            trace(&format!("app <- {cmd} #{}", self.next));
            return Ok(v);
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.stdin.write_all(b"{\"cmd\":\"quit\",\"id\":0}\n");
        let _ = self.stdin.flush();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// RM_LIVE_TRACE=<file>: the app's side of each call in the same file the server logs to (diagnostics).
fn trace(line: &str) {
    use std::io::Write;
    let Some(p) = std::env::var_os("RM_LIVE_TRACE") else { return };
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) { let _ = writeln!(f, "{line}"); }
}
