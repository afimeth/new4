//! Receipt chain verification, equivalent to health/verify-receipts.mjs.
//!
//! Each row's hash is sha256 over the exact JSON text the gateway wrote for the row without its
//! "hash" member. We rebuild that text from the raw line (members kept byte for byte, in their
//! original order) instead of re-serialising, so key order and number/string formatting are the
//! gateway's own. Only whitespace outside strings is dropped (JSON.stringify writes none).
//!
//! Known, intended difference from the JS verifier: the JS one re-serialises after JSON.parse, so
//! it accepts a row whose text was rewritten into an equivalent spelling (`1.0` for `1`, `\u0041`
//! for `A`, `\/` for `/`). This verifier rejects such rows: they are not the bytes the gateway wrote.

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Same shape and key order as the JSON line printed by verify-receipts.mjs.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Report {
    pub ok: bool,
    pub rows: usize,
    pub boots: usize,
    pub head: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broken_at: Option<Broken>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Broken {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<Value>,
    pub reason: String,
}

/// One parsed row: the decoded value plus the canonical text used for its hash.
#[derive(Debug, Clone)]
pub struct Row {
    pub value: Value,
    pub hashed_text: String,
    pub hash: Option<Value>,
}

impl Row {
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.value.get(key).and_then(Value::as_str)
    }
}

/// Parse one line. Errors only on malformed JSON or a row that is not an object.
pub fn parse_row(line: &str) -> Result<Row, String> {
    let value: Value = serde_json::from_str(line).map_err(|e| format!("invalid JSON: {e}"))?;
    if !value.is_object() {
        return Err("row is not a JSON object".into());
    }
    let members = scan_members(line.trim())?;
    let mut kept = Vec::new();
    let mut hash = None;
    for m in &members {
        if m.key == "hash" {
            // Like JS destructuring after JSON.parse: the last "hash" wins, all are removed.
            hash = Some(serde_json::from_str::<Value>(m.value).map_err(|e| e.to_string())?);
        } else {
            kept.push(compact(m.text));
        }
    }
    let hashed_text = format!("{{{}}}", kept.join(","));
    Ok(Row { value, hashed_text, hash })
}

/// Split the raw text of a log into rows (blank lines are skipped, as in the JS verifier).
pub fn parse_log(text: &str) -> Result<Vec<Row>, (usize, String)> {
    text.split('\n')
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .enumerate()
        .map(|(i, l)| parse_row(l).map_err(|e| (i + 1, e)))
        .collect()
}

pub fn verify_rows(rows: &[Row]) -> Report {
    let mut prev = GENESIS.to_string();
    let mut seq: f64 = 0.0;
    let mut boots = BTreeSet::new();
    let mut bad = None;
    for row in rows {
        let entry_seq = row.value.get("seq").cloned();
        let broken = |reason: &str| Broken { seq: entry_seq.clone(), reason: reason.into() };
        let this_seq = entry_seq.as_ref().and_then(Value::as_f64);
        if this_seq != Some(seq + 1.0) {
            bad = Some(broken("sequence gap"));
            break;
        }
        if row.get_str("previous") != Some(prev.as_str()) {
            bad = Some(broken("previous hash does not link"));
            break;
        }
        let actual = sha256_hex(row.hashed_text.as_bytes());
        let stated = row.hash.as_ref().and_then(Value::as_str);
        if stated != Some(actual.as_str()) {
            bad = Some(broken("row hash mismatch"));
            break;
        }
        prev = actual;
        seq = this_seq.unwrap_or(0.0);
        // JS Set semantics: a missing boot_id counts as one distinct "undefined" value.
        boots.insert(row.value.get("boot_id").map(|v| v.to_string()).unwrap_or_default());
    }
    Report { ok: bad.is_none(), rows: rows.len(), boots: boots.len(), head: prev, broken_at: bad }
}

pub fn verify_text(text: &str) -> Report {
    match parse_log(text) {
        Ok(rows) => verify_rows(&rows),
        Err((line, e)) => Report {
            ok: false,
            rows: 0,
            boots: 0,
            head: GENESIS.to_string(),
            broken_at: Some(Broken { seq: None, reason: format!("line {line}: {e}") }),
        },
    }
}

struct Member<'a> {
    key: String,
    text: &'a str,
    value: &'a str,
}

/// Find the top-level members of a JSON object, keeping their raw text.
fn scan_members(s: &str) -> Result<Vec<Member<'_>>, String> {
    let b = s.as_bytes();
    let mut i = 0;
    let err = |m: &str, at: usize| Err(format!("{m} at byte {at}"));
    skip_ws(b, &mut i);
    if b.get(i) != Some(&b'{') {
        return err("expected object", i);
    }
    i += 1;
    let mut out = Vec::new();
    skip_ws(b, &mut i);
    if b.get(i) == Some(&b'}') {
        i += 1;
    } else {
        loop {
            skip_ws(b, &mut i);
            let start = i;
            let kend = scan_string(b, i)?;
            let key: String = serde_json::from_str(&s[start..kend]).map_err(|e| e.to_string())?;
            i = kend;
            skip_ws(b, &mut i);
            if b.get(i) != Some(&b':') {
                return err("expected ':'", i);
            }
            i += 1;
            skip_ws(b, &mut i);
            let vstart = i;
            let vend = scan_value(b, i)?;
            out.push(Member { key, text: &s[start..vend], value: &s[vstart..vend] });
            i = vend;
            skip_ws(b, &mut i);
            match b.get(i) {
                Some(b',') => i += 1,
                Some(b'}') => {
                    i += 1;
                    break;
                }
                _ => return err("expected ',' or '}'", i),
            }
        }
    }
    skip_ws(b, &mut i);
    if i != b.len() {
        return err("trailing data", i);
    }
    Ok(out)
}

/// Drop whitespace outside strings. JSON.stringify never writes any, so this only undoes
/// formatting added after the fact; everything else stays byte for byte.
fn compact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let (mut in_str, mut esc) = (false, false);
    for c in text.chars() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            out.push(c);
        } else if !matches!(c, ' ' | '\t' | '\n' | '\r') {
            out.push(c);
        }
    }
    out
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while matches!(b.get(*i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        *i += 1;
    }
}

/// Returns the index just after the closing quote.
fn scan_string(b: &[u8], mut i: usize) -> Result<usize, String> {
    if b.get(i) != Some(&b'"') {
        return Err(format!("expected string at byte {i}"));
    }
    i += 1;
    while let Some(&c) = b.get(i) {
        match c {
            b'\\' => i += 2,
            b'"' => return Ok(i + 1),
            _ => i += 1,
        }
    }
    Err("unterminated string".into())
}

/// Returns the index just after the value that starts at `i`.
fn scan_value(b: &[u8], mut i: usize) -> Result<usize, String> {
    match b.get(i) {
        Some(b'"') => scan_string(b, i),
        Some(b'{' | b'[') => {
            let mut depth = 0usize;
            while let Some(&c) = b.get(i) {
                match c {
                    b'"' => {
                        i = scan_string(b, i)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            Err("unterminated container".into())
        }
        Some(_) => {
            let start = i;
            while let Some(&c) = b.get(i) {
                if matches!(c, b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r') {
                    break;
                }
                i += 1;
            }
            if i == start {
                Err(format!("expected value at byte {i}"))
            } else {
                Ok(i)
            }
        }
        None => Err("unexpected end of row".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_hash_wherever_it_is() {
        let r = parse_row(r#"{"a":1,"hash":"x","b":{"c":"}\"{"}}"#).unwrap();
        assert_eq!(r.hashed_text, r#"{"a":1,"b":{"c":"}\"{"}}"#);
        let r = parse_row(r#"{ "a" : [1, 2], "s":"x y" , "hash":"x" }"#).unwrap();
        assert_eq!(r.hashed_text, r#"{"a":[1,2],"s":"x y"}"#);
        let r = parse_row(r#"{"hash":"x"}"#).unwrap();
        assert_eq!(r.hashed_text, "{}");
        let r = parse_row(r#"{"a":[1,{"hash":2}],"hash":"x"}"#).unwrap();
        assert_eq!(r.hashed_text, r#"{"a":[1,{"hash":2}]}"#);
    }

    #[test]
    fn escaped_key_counts_as_hash() {
        let r = parse_row(r#"{"a":1,"hash":"x"}"#).unwrap();
        assert_eq!(r.hashed_text, r#"{"a":1}"#);
        assert_eq!(r.hash, Some(Value::String("x".into())));
    }

    #[test]
    fn builds_and_breaks_a_chain() {
        let mut prev = GENESIS.to_string();
        let mut log = String::new();
        for seq in 1..=3 {
            let body = format!(r#"{{"seq":{seq},"boot_id":"b","previous":"{prev}"}}"#);
            let h = sha256_hex(body.as_bytes());
            log.push_str(&format!("{},\"hash\":\"{h}\"}}\n", &body[..body.len() - 1]));
            prev = h;
        }
        let r = verify_text(&log);
        assert!(r.ok, "{r:?}");
        assert_eq!((r.rows, r.boots, r.head.as_str()), (3, 1, prev.as_str()));
        let r = verify_text(&log.replacen("\"boot_id\":\"b\"", "\"boot_id\":\"c\"", 1));
        assert_eq!(r.broken_at.unwrap().reason, "row hash mismatch");
    }
}
