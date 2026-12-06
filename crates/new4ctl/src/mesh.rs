//! `mesh status` and `mesh prove`.

use crate::chain;
use crate::nodes::{Node, Nodes};
use crate::transport;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const STATUS_TIMEOUT: Duration = Duration::from_secs(20);
const EXEC_TIMEOUT: Duration = Duration::from_secs(90);

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

/// Run `f` for every node in parallel and return the results in file order.
fn each<T: Send>(nodes: &[Node], f: impl Fn(&Node) -> T + Sync) -> Vec<T> {
    std::thread::scope(|sc| {
        let hs: Vec<_> = nodes.iter().map(|n| sc.spawn(|| f(n))).collect();
        hs.into_iter().map(|h| h.join().expect("node worker panicked")).collect()
    })
}

/// `Some(reason)` when the nodes file names a realm and the gateway reports another one.
fn wrong_realm(want: Option<&str>, got: &str) -> Option<String> {
    match want {
        Some(w) if w != got => Some(format!("wrong_realm: gateway reports realm '{got}', nodes file says '{w}'")),
        _ => None,
    }
}

pub fn status(file: &Nodes) -> bool {
    let nodes = &file.list;
    let want = file.realm.as_deref();
    let rows = each(nodes, |n| match transport::call(n, "new4_node", &json!({}), STATUS_TIMEOUT) {
        Ok((v, rtt)) if v.get("ok") == Some(&Value::Bool(true)) => {
            let d = &v["data"];
            let reach = match wrong_realm(want, &s(d, "realm")) {
                Some(why) => format!("no: {why}"),
                None => "yes".to_string(),
            };
            (n.name.clone(), s(d, "realm"), s(d, "version"), s(d, "boot_id"), reach, rtt.as_millis().to_string())
        }
        Ok((v, rtt)) => {
            let e = format!("no: {}", s(&v, "error"));
            (n.name.clone(), "-".into(), "-".into(), "-".into(), e, rtt.as_millis().to_string())
        }
        Err(e) => (n.name.clone(), "-".into(), "-".into(), "-".into(), format!("no: {e}"), "-".into()),
    });
    println!("{:<10} {:<10} {:<14} {:<36} {:>7}  REACHABLE", "NODE", "REALM", "VERSION", "BOOT_ID", "RTT_MS");
    let mut all = true;
    for (name, realm, ver, boot, reach, rtt) in &rows {
        all &= reach == "yes";
        println!("{name:<10} {realm:<10} {ver:<14} {boot:<36} {rtt:>7}  {reach}");
    }
    let up = rows.iter().filter(|r| r.4 == "yes").count();
    println!("{up}/{} nodes reachable", rows.len());
    all
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    let ok = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).is_ok();
    if !ok {
        // Fallback still unique per call: time plus process id.
        let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        return chain::sha256_hex(format!("{t}-{}", std::process::id()).as_bytes())[..bytes * 2].to_string();
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// A fresh operation id: 8-100 chars of [a-zA-Z0-9._-].
pub fn operation_id(node: &str) -> String {
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    let name: String = node.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')).take(40).collect();
    format!("prove-{name}-{ms}-{}", random_hex(8))
}

#[derive(Default)]
struct Checks {
    lines: Vec<(bool, String)>,
}

impl Checks {
    fn pass(&mut self, m: String) {
        self.lines.push((true, m));
    }
    fn fail(&mut self, m: String) {
        self.lines.push((false, m));
    }
    fn check(&mut self, ok: bool, pass: String, fail: String) -> bool {
        if ok {
            self.pass(pass)
        } else {
            self.fail(fail)
        }
        ok
    }
    fn all_ok(&self) -> bool {
        !self.lines.is_empty() && self.lines.iter().all(|l| l.0)
    }
}

#[derive(Clone)]
pub struct Opts {
    pub baseline: Option<BTreeMap<String, Value>>,
    pub expect_restart: Vec<String>,
}

struct NodeResult {
    checks: Checks,
    summary: Option<Value>,
}

fn prove_node(n: &Node, realm: Option<&str>, o: &Opts) -> NodeResult {
    let mut c = Checks::default();
    let mut summary = None;
    // Each step returns None to stop early; the FAIL line is already recorded.
    let _ = (|| -> Option<()> {
        // 1. The gateway answers and says who it is.
        let (node, rtt) = match transport::call(n, "new4_node", &json!({}), STATUS_TIMEOUT) {
            Ok(x) => x,
            Err(e) => {
                c.fail(format!("gateway answers: {e}"));
                return None;
            }
        };
        let d = &node["data"];
        let (node_id, boot) = (s(d, "node_id"), s(d, "boot_id"));
        let ok = node["ok"] == json!(true) && !node_id.is_empty() && !boot.is_empty() && d["canonical_writer"] == json!(false);
        if !ok {
            c.fail(format!("gateway answers: unexpected reply (error '{}')", s(&node, "error")));
            return None;
        }
        // A gateway of another realm is never proven as part of this one.
        if let Some(why) = wrong_realm(realm, &s(d, "realm")) {
            c.fail(format!("gateway answers: {why}"));
            return None;
        }
        c.pass(format!("gateway answers: node_id {node_id}, realm {}, boot {boot}, {} ms", s(d, "realm"), rtt.as_millis()));

        // 2. One authorised command with a fresh operation id and marker.
        let op = operation_id(&n.name);
        let marker = format!("new4-mark-{}", random_hex(12));
        let args = json!({"node_id": node_id, "command": format!("echo {marker}"), "operation_id": op});
        let exec = match transport::call(n, "new4_shell_exec", &args, EXEC_TIMEOUT) {
            Ok((v, _)) => v,
            Err(e) => {
                c.fail(format!("command ran: {e}"));
                return None;
            }
        };
        let stdout = exec["data"]["stdout"].as_str().unwrap_or("").to_string();
        let ran = exec["ok"] == json!(true) && exec["data"]["exit_code"] == json!(0) && stdout == format!("{marker}\n");
        if !c.check(
            ran,
            format!("command ran: operation {op} printed marker {marker}"),
            format!("command ran: ok={} exit={} error='{}'", exec["ok"], exec["data"]["exit_code"], s(&exec, "error")),
        ) {
            return None;
        }

        // 3. The gateway's own receipt for it matches what we saw.
        let rc = &exec["receipt"];
        let rc_hash = s(rc, "hash");
        let out_sha = chain::sha256_hex(stdout.as_bytes());
        let rc_ok = s(rc, "phase") == "result"
            && s(rc, "operation_id") == op
            && s(rc, "boot_id") == boot
            && rc["verification"]["stdout_sha256"].as_str() == Some(out_sha.as_str())
            && rc_hash.len() == 64;
        c.check(
            rc_ok,
            format!("receipt returned: seq {}, stdout sha256 matches, boot matches", rc["seq"]),
            "receipt returned: missing or does not match the command output".to_string(),
        );

        // 4. Replaying the same operation id must not run the command again.
        match transport::call(n, "new4_shell_exec", &args, EXEC_TIMEOUT) {
            Ok((v, _)) => {
                let same = v["replayed"] == json!(true) && v["receipt"]["hash"].as_str() == Some(rc_hash.as_str());
                c.check(
                    same,
                    "replay answered from the receipt (replayed:true, same receipt hash)".into(),
                    format!("replay: expected replayed:true with the same receipt, got ok={} replayed={}", v["ok"], v["replayed"]),
                );
            }
            Err(e) => c.fail(format!("replay: {e}")),
        }

        // 5. Fetch the raw log and verify the whole chain here, in Rust.
        let text = match transport::fetch_receipts(n, STATUS_TIMEOUT) {
            Ok(t) => t,
            Err(e) => {
                c.fail(format!("chain intact: {e}"));
                return None;
            }
        };
        let rows = match chain::parse_log(&text) {
            Ok(r) => r,
            Err((l, e)) => {
                c.fail(format!("chain intact: line {l}: {e}"));
                return None;
            }
        };
        let rep = chain::verify_rows(&rows);
        let why = rep.broken_at.as_ref().map(|b| format!("{} at seq {}", b.reason, b.seq.as_ref().map(|v| v.to_string()).unwrap_or("?".into()))).unwrap_or_default();
        c.check(
            rep.ok && rep.rows > 0,
            format!("chain intact: {} rows, {} boots, head {}", rep.rows, rep.boots, &rep.head[..16]),
            format!("chain broken: {why}"),
        );

        // 6. Exactly one intent and one result for this operation id, and the result is the one we were given.
        let of_op: Vec<&chain::Row> = rows.iter().filter(|r| r.get_str("operation_id") == Some(op.as_str())).collect();
        let intents = of_op.iter().filter(|r| r.get_str("phase") == Some("intent")).count();
        let results: Vec<_> = of_op.iter().filter(|r| r.get_str("phase") == Some("result")).collect();
        let hit = results.len() == 1 && results[0].hash.as_ref().and_then(Value::as_str) == Some(rc_hash.as_str());
        c.check(
            intents == 1 && hit,
            format!("receipt in log: 1 intent + 1 result for {op}, hash {}", &rc_hash[..16.min(rc_hash.len())]),
            format!("receipt in log: {intents} intent and {} result rows for {op} (want 1 and 1, matching hash)", results.len()),
        );

        // 7. Against a baseline: the chain continued from where it was, and the boot changed only where expected.
        let last = rows.last().map(|r| r.value["seq"].as_u64().unwrap_or(0)).unwrap_or(0);
        if let Some(b) = o.baseline.as_ref().and_then(|m| m.get(&n.name)) {
            let (bseq, bhead, bboot) = (b["seq"].as_u64().unwrap_or(0), s(b, "head"), s(b, "boot_id"));
            let at = rows.iter().find(|r| r.value["seq"].as_u64() == Some(bseq));
            let kept = bseq > 0 && at.and_then(|r| r.hash.as_ref()).and_then(Value::as_str) == Some(bhead.as_str());
            c.check(
                kept && last > bseq,
                format!("chain continues: row {bseq} still has the baseline hash, log grew to {last}"),
                format!("chain does not continue from baseline row {bseq}"),
            );
            if o.expect_restart.contains(&n.name) {
                let new_rows = rows.iter().filter(|r| r.value["seq"].as_u64().unwrap_or(0) > bseq && r.get_str("boot_id") == Some(boot.as_str())).count();
                c.check(
                    boot != bboot && new_rows > 0,
                    format!("restart seen: boot {bboot} -> {boot}, {new_rows} new rows under the new boot"),
                    format!("restart expected but boot id is still {boot}"),
                );
            } else {
                c.check(
                    boot == bboot,
                    format!("no restart: boot {boot} unchanged"),
                    format!("unexpected restart: boot {bboot} -> {boot}"),
                );
            }
        } else if o.baseline.is_some() {
            c.fail("chain continues: node missing from baseline".into());
        }
        summary = Some(json!({"boot_id": boot, "seq": last, "head": rep.head}));
        Some(())
    })();
    NodeResult { checks: c, summary }
}

/// Returns (all passed, summary per node for --save).
pub fn prove(file: &Nodes, o: &Opts) -> (bool, BTreeMap<String, Value>) {
    let nodes = &file.list;
    let realm = file.realm.as_deref();
    let results = each(nodes, |n| prove_node(n, realm, o));
    let mut all = !nodes.is_empty();
    let mut saved = BTreeMap::new();
    let width = nodes.iter().map(|n| n.name.len()).max().unwrap_or(4);
    for (n, r) in nodes.iter().zip(&results) {
        for (ok, line) in &r.checks.lines {
            println!("{}  {:<width$}  {line}", if *ok { "PASS" } else { "FAIL" }, n.name);
        }
        let node_ok = r.checks.all_ok();
        all &= node_ok;
        println!("{}  {:<width$}  NODE {}", if node_ok { "PASS" } else { "FAIL" }, n.name, if node_ok { "PROVEN" } else { "NOT PROVEN" });
        if let Some(sm) = &r.summary {
            saved.insert(n.name.clone(), sm.clone());
        }
    }
    let passed: usize = results.iter().map(|r| r.checks.lines.iter().filter(|l| l.0).count()).sum();
    let total: usize = results.iter().map(|r| r.checks.lines.len()).sum();
    println!("{passed}/{total} checks passed on {} nodes", nodes.len());
    println!("RESULT {}", if all { "PASS" } else { "FAIL" });
    (all, saved)
}

#[cfg(test)]
mod tests {
    #[test]
    fn realm_check() {
        assert!(super::wrong_realm(None, "beta").is_none());
        assert!(super::wrong_realm(Some("alpha"), "alpha").is_none());
        assert!(super::wrong_realm(Some("alpha"), "beta").unwrap().starts_with("wrong_realm"));
        assert!(super::wrong_realm(Some("alpha"), "").is_some());
    }

    #[test]
    fn operation_ids_are_valid_and_unique() {
        let a = super::operation_id("room1");
        let b = super::operation_id("room1");
        assert_ne!(a, b);
        assert!((8..=100).contains(&a.len()));
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')));
    }
}
