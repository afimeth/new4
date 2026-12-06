//! Talk to a node's gateway: locally by running `<prefix>/bin/new4-gate`, remotely by running the
//! same command through the system `ssh` with strict host key checking. The gateway token never
//! leaves the node: `new4-gate --call` reads it there.

use crate::nodes::{Node, Transport};
use serde_json::Value;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct Output {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub elapsed: Duration,
}

/// Quote one word for a POSIX shell.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r#"'\''"#))
}

fn command_for(node: &Node, argv: &[String]) -> Command {
    match &node.transport {
        Transport::Local => {
            let mut c = Command::new(&argv[0]);
            c.args(&argv[1..]);
            c
        }
        Transport::Ssh(s) => {
            let mut c = Command::new("ssh");
            c.arg("-F").arg("none");
            for o in [
                "BatchMode=yes".to_string(),
                "StrictHostKeyChecking=yes".to_string(),
                format!("UserKnownHostsFile={}", s.known_hosts.display()),
                "GlobalKnownHostsFile=/dev/null".to_string(),
                "UpdateHostKeys=no".to_string(),
                "IdentitiesOnly=yes".to_string(),
                "IdentityAgent=none".to_string(),
                "PasswordAuthentication=no".to_string(),
                "KbdInteractiveAuthentication=no".to_string(),
                "ConnectTimeout=8".to_string(),
                "ServerAliveInterval=10".to_string(),
                "ServerAliveCountMax=3".to_string(),
                "LogLevel=ERROR".to_string(),
            ] {
                c.arg("-o").arg(o);
            }
            c.arg("-T").arg("-i").arg(&s.identity_file);
            c.arg("-p").arg(s.port.to_string()).arg("-l").arg(&s.user);
            let remote: Vec<String> = argv.iter().map(|a| sh_quote(a)).collect();
            c.arg("--").arg(&s.host).arg(remote.join(" "));
            c
        }
    }
}

/// Run argv on the node with a hard timeout. stdin is closed.
pub fn run(node: &Node, argv: &[String], timeout: Duration) -> Result<Output, String> {
    let mut cmd = command_for(node, argv);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| format!("cannot start {:?}: {e}", cmd.get_program()))?;
    let mut out = child.stdout.take().expect("piped");
    let mut err = child.stderr.take().expect("piped");
    let t_out = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let t_err = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let status = loop {
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            break st;
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("timed out after {} s", timeout.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let elapsed = started.elapsed();
    Ok(Output {
        status: status.code(),
        stdout: t_out.join().unwrap_or_default(),
        stderr: t_err.join().unwrap_or_default(),
        elapsed,
    })
}

fn gate(node: &Node) -> String {
    node.prefix.join("bin/new4-gate").to_string_lossy().into_owned()
}

pub fn receipts_path(node: &Node) -> String {
    node.prefix.join("realmdoor/state/realmdoor/receipts.jsonl").to_string_lossy().into_owned()
}

/// The last non-empty line: for ssh that is the reason (banners come first).
fn last_line(s: &str) -> String {
    let l = s.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
    l.chars().take(200).collect()
}

/// Call one gateway tool through `new4-gate --call`. Returns the gateway's JSON reply and the
/// round-trip time. The reply is returned even when the gateway says ok:false.
pub fn call(node: &Node, tool: &str, args: &Value, timeout: Duration) -> Result<(Value, Duration), String> {
    let argv = vec![gate(node), "--call".into(), tool.into(), args.to_string()];
    let o = run(node, &argv, timeout)?;
    match serde_json::from_str::<Value>(o.stdout.trim()) {
        Ok(v) if v.is_object() => Ok((v, o.elapsed)),
        _ => {
            let why = if o.stderr.trim().is_empty() { last_line(&o.stdout) } else { last_line(&o.stderr) };
            Err(format!("no gateway reply (exit {}): {why}", exit_str(o.status)))
        }
    }
}

/// Fetch the raw receipt log text. It is read straight from the node's state directory, not
/// through the gateway, so the verifier does not have to trust the gateway's own view.
pub fn fetch_receipts(node: &Node, timeout: Duration) -> Result<String, String> {
    let path = receipts_path(node);
    match &node.transport {
        Transport::Local => std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}")),
        Transport::Ssh(_) => {
            let o = run(node, &["cat".into(), path.clone()], timeout)?;
            if o.status == Some(0) {
                Ok(o.stdout)
            } else {
                Err(format!("cannot read {path} (exit {}): {}", exit_str(o.status), last_line(&o.stderr)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("a b"), "'a b'");
        assert_eq!(sh_quote(r#"{"x":"it's"}"#), r#"'{"x":"it'\''s"}'"#);
    }
}

/// "255", or "signal" when the process was killed; never the Some(255) debug form.
fn exit_str(code: Option<i32>) -> String {
    code.map_or_else(|| "signal".to_string(), |c| c.to_string())
}
