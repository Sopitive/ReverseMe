//! Short-lived CLI calls (used for bulk data that would not fit one MCP page).
use super::backend::{Cancel, Env};
use super::error::RmError;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct Output {
    pub stdout: String,
    pub stderr: String,
}

pub fn configure(cmd: &mut Command, env: &Env) {
    cmd.current_dir(&env.root).env("REVERSEME_ROOT", &env.root);
    if let Some(a) = &env.annot {
        cmd.env("REVERSEME_ANNOT_DIR", a);
    }
    for (k, v) in &env.extra {
        if !v.trim().is_empty() { cmd.env(k, v.trim()); }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
}

pub fn run(env: &Env, args: &[String], cancel: &Cancel, timeout: Duration) -> Result<Output, RmError> {
    run_code(env, args, cancel, timeout, false).map(|(o, _)| o)
}

/// Like `run`, but with `any_exit` a non-zero exit is not an error: the caller reads the exit code
/// (verbs such as `symeq` report their verdict through it: 0 / 7 / 8).
pub fn run_code(env: &Env, args: &[String], cancel: &Cancel, timeout: Duration, any_exit: bool) -> Result<(Output, i32), RmError> {
    run_input(env, args, None, cancel, timeout, any_exit)
}

/// `run_code` with text on the command's standard input (secrets: never in the argument list, which other programs can read).
pub fn run_input(env: &Env, args: &[String], input: Option<&str>, cancel: &Cancel, timeout: Duration, any_exit: bool) -> Result<(Output, i32), RmError> {
    let shown = format!("reverseme {}", args.join(" "));
    let mut cmd = Command::new(&env.exe);
    cmd.args(args).stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    configure(&mut cmd, env);
    let mut child = cmd.spawn().map_err(|e| RmError::new(&shown, format!("could not start reverseme: {e}")))?;
    if let (Some(t), Some(mut si)) = (input, child.stdin.take()) {
        use std::io::Write;
        si.write_all(t.as_bytes()).ok();   // dropped here: end of input
    }
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let t1 = std::thread::spawn(move || {
        let mut b = Vec::new();
        so.read_to_end(&mut b).ok();
        b
    });
    let t2 = std::thread::spawn(move || {
        let mut b = Vec::new();
        se.read_to_end(&mut b).ok();
        b
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(e) => return Err(RmError::new(&shown, format!("wait failed: {e}"))),
        }
        if cancel.is_cancelled() {
            child.kill().ok();
            child.wait().ok();
            return Err(RmError::cancelled(&shown));
        }
        if start.elapsed() > timeout {
            child.kill().ok();
            child.wait().ok();
            return Err(RmError::new(&shown, format!("timed out after {}s", timeout.as_secs())));
        }
        std::thread::sleep(Duration::from_millis(15));
    };
    let stdout = String::from_utf8_lossy(&t1.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&t2.join().unwrap_or_default()).into_owned();
    let code = status.code().unwrap_or(-1);
    if any_exit && code >= 0 {
        return Ok((Output { stdout, stderr }, code));
    }
    if !status.success() {
        let msg = stderr.lines().rev().find(|l| l.contains("ERROR") || !l.starts_with("[ReverseMe]")).unwrap_or("command failed").to_string();
        return Err(RmError::new(&shown, msg).with_detail(stderr));
    }
    Ok((Output { stdout, stderr }, code))
}
