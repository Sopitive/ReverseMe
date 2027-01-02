//! A persistent `reverseme repl --rpc` process. The hot per-function views (decompile, disassembly,
//! instruction JSON) spawn one fresh backend process per call through the MCP `run` tool, and on a large
//! binary that re-loads the names + type DB + analysis every time (seconds per click). A warm repl pays
//! that load once and then answers each command in ~tens of milliseconds, reusing the process-wide caches.
//!
//! One command at a time: the Backend serializes access behind a mutex. A command runs to completion before
//! the next is sent -- cancellation is coarse (a warm command returns almost immediately; only the one-time
//! cold load cannot be interrupted mid-read, and a cancel then simply drops/kills the process).
use super::backend::{Cancel, Env};
use super::error::RmError;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// Printed by `repl --rpc` after each command; starts with 0x01, which never appears in command output.
const MARKER: &str = "\u{1}RM_REPL_DONE";

pub struct Warm {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
}

impl Warm {
    pub fn start(env: &Env) -> Result<Warm, RmError> {
        let mut cmd = Command::new(&env.exe);
        cmd.arg("repl").arg("--rpc").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        super::proc::configure(&mut cmd, env);
        cmd.env("REVERSEME_PRIORITY", "normal");   // the function someone is looking at: not behind every background job of the computer
        let mut child = cmd.spawn().map_err(|e| RmError::new("repl --rpc", format!("could not start warm backend: {e}")))?;
        let stdin = child.stdin.take().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Ok(Warm { child, stdin, out })
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Send one command line (same grammar as `script`/`repl`) and read its output up to the end marker.
    pub fn run(&mut self, line: &str, _cancel: &Cancel) -> Result<String, RmError> {
        writeln!(self.stdin, "{line}").and_then(|_| self.stdin.flush())
            .map_err(|e| RmError::new(line, format!("warm backend write failed: {e}")))?;
        let mut text = String::new();
        let mut buf = String::new();
        loop {
            buf.clear();
            let n = self.out.read_line(&mut buf).map_err(|e| RmError::new(line, format!("warm backend read failed: {e}")))?;
            if n == 0 {
                return Err(RmError::new(line, "warm backend exited".to_string()));
            }
            if buf.starts_with(MARKER) {
                // "\x01RM_REPL_DONE ok|fail". A failed command is an error, not text to show: the repl prints
                // `[ERROR] ...` and `!! line N FAILED` on stdout (and still says `ok`), which would otherwise be
                // shown as the decompile -- e.g. "couldn't find <module> on disk" for a module registered after
                // this process read the profile. The caller drops this process and falls back to MCP.
                // ARM C reconstruction has distinct nonzero statuses for
                // usable assembly. Keep the diagnostic and listing visible.
                if line.starts_with("func ") && !line.contains("--linemap") &&
                    text.lines().any(|l| (l.starts_with("// assembly_fallback") ||
                        l.starts_with("// unknown_signature")) && l.ends_with("Showing assembly.")) {
                    let listing = text.split("\n!! line ").next().unwrap_or(&text);
                    return Ok(strip_echo(listing, line));
                }
                if buf.contains("fail") || failed(&text) {
                    return Err(RmError::new(line, text.lines().find(|l| l.starts_with("[ERROR]")).unwrap_or("the command failed in the warm backend").to_string()));
                }
                return Ok(strip_echo(&text, line));
            }
            text.push_str(&buf);
        }
    }
}

/// The repl echoes each command (`$ func m 0x1000`, after a blank line) before its output: not part of it.
fn strip_echo(text: &str, line: &str) -> String {
    let echo = format!("$ {}", line.trim());
    let mut rest = text;
    loop {
        let (first, tail) = match rest.find('\n') { Some(i) => (&rest[..i], &rest[i + 1..]), None => (rest, "") };
        let f = first.trim_end_matches('\r');
        if f.trim().is_empty() && !tail.is_empty() || f == echo {
            rest = tail;
            if f == echo { break; }
        } else {
            break;
        }
    }
    rest.to_string()
}

/// The repl's own failure report for a command (`!! line N FAILED (exit ..)`), at the start of a line.
fn failed(text: &str) -> bool {
    text.lines().any(|l| l.starts_with("!! line ") && l.contains(" FAILED"))
}

impl Drop for Warm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_failed_command_is_recognised() {
        let t = "\n$ func haloreach_debug.dll 0x1000\n[ERROR] couldn't find haloreach_debug.dll on disk. Pass --dll <path>.\n!! line 1 FAILED (exit 2)\n// [0 ms]\n";
        assert!(super::failed(t));
        assert_eq!(super::strip_echo("\n$ func m 0x10\nint f(void)\n\n{\n}\n", "func m 0x10"), "int f(void)\n\n{\n}\n");
        assert_eq!(super::strip_echo("int f(void)\n", "func m 0x10"), "int f(void)\n"); // no echo: unchanged
        assert!(!super::failed("int f(void)\n{\n  // !! line 1 FAILED is only a report at a line start\n}\n"));
    }
}
