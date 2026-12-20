//! The Rust verifier must agree with health/verify-receipts.mjs, line for line, on a real
//! gateway log and on tampered copies of it.
//!
//! The fixture was written by the real Realmdoor gateway (three boots, shell commands, a replay,
//! errors, non-ASCII and escaped strings). Needs `node` on PATH; the test fails if it is missing.

use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn fixture() -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/receipts.jsonl")).unwrap()
}

fn run_both(name: &str, text: &str) -> (String, i32, String, i32) {
    let dir = std::env::temp_dir().join(format!("new4ctl-eq-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join(format!("{name}.jsonl"));
    std::fs::write(&f, text).unwrap();
    let js = Command::new("node")
        .arg(repo().join("health/verify-receipts.mjs"))
        .arg(&f)
        .output()
        .expect("node must be installed to run the equivalence test");
    let rs = Command::new(env!("CARGO_BIN_EXE_new4ctl")).arg("verify").arg(&f).output().unwrap();
    (
        String::from_utf8_lossy(&js.stdout).trim().to_string(),
        js.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&rs.stdout).trim().to_string(),
        rs.status.code().unwrap_or(-1),
    )
}

fn lines(t: &str) -> Vec<String> {
    t.lines().map(str::to_string).collect()
}

fn join(l: &[String]) -> String {
    l.iter().map(|x| format!("{x}\n")).collect()
}

#[test]
fn same_verdict_on_real_and_tampered_logs() {
    let base = fixture();
    let l = lines(&base);
    assert!(l.len() >= 10, "fixture too small");

    let mut cases: Vec<(&str, String, bool)> = vec![("original", base.clone(), true)];
    // Flip a field inside a row (same edit as tests/acceptance/clean-node.sh step 6).
    cases.push(("field-edit", base.replacen("\"ok\":true", "\"ok\":false", 1), false));
    // Change one character of a non-ASCII string.
    cases.push(("unicode-edit", base.replacen('☃', "*", 1), false));
    // Remove a row from the middle.
    let mut d = l.clone();
    d.remove(4);
    cases.push(("row-deleted", join(&d), false));
    // Swap two rows.
    let mut s = l.clone();
    s.swap(2, 3);
    cases.push(("rows-swapped", join(&s), false));
    // Truncate: a shorter but intact prefix is still a valid chain.
    cases.push(("truncated", join(&l[..6]), true));
    // Replace a stated hash.
    let mut h = l.clone();
    let i = h[6].find("\"hash\":\"").unwrap() + 8;
    h[6].replace_range(i..i + 4, "beef");
    cases.push(("hash-edit", join(&h), false));
    // Reorder keys in one row: same content, different text, so the hash must not match.
    let mut k = l.clone();
    k[5] = k[5].replacen("\"seq\":6,\"at\":", "\"at\":", 1).replacen(",\"node_id\"", ",\"seq\":6,\"node_id\"", 1);
    assert_ne!(k[5], l[5]);
    cases.push(("keys-reordered", join(&k), false));
    // Pretty spacing that JSON.parse ignores: both verifiers must still accept it.
    let mut w = l.clone();
    w[1] = w[1].replacen("\",\"", "\", \"", 3).replacen(":", ": ", 2);
    cases.push(("whitespace-only", join(&w), true));
    // Blank lines are skipped by both.
    cases.push(("blank-lines", base.replacen('\n', "\n\n", 3), true));
    // Empty file is an empty, intact chain.
    cases.push(("empty", String::new(), true));

    for (name, text, want_ok) in cases {
        let (js, jc, rs, rc) = run_both(name, &text);
        assert_eq!(js, rs, "{name}: outputs differ\n js: {js}\n rs: {rs}");
        assert_eq!(jc, rc, "{name}: exit codes differ");
        assert_eq!(jc == 0, want_ok, "{name}: unexpected verdict {js}");
        println!("{name:<16} js==rs exit {jc}  {js}");
    }
}

#[test]
fn both_reject_malformed_json() {
    let mut l = lines(&fixture());
    l[3].truncate(20);
    let (_, jc, _, rc) = run_both("malformed", &join(&l));
    assert_ne!(jc, 0);
    assert_ne!(rc, 0);
}
