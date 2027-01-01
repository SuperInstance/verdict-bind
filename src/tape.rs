//! Fleet-cell-compatible hash-chained tape: envelope
//! `{seq, ts, measurement, prev_hash, sha256}` with the chain hash
//! `sha256(canonical_json({seq, ts, measurement, prev_hash}))`, keys sorted
//! by UTF-8 byte order, compact separators, genesis `prev_hash` = 64 zeros.
//!
//! Mirrors `write-witness/src/tape.rs` (unoq-witness/tape.py semantics), so
//! witness tapes, prereg ledgers, AND verdict-bind journals are all readable
//! by `fleet-cell verify` and `verify_tape.py` byte-for-byte. Envelope `ts`
//! is an INTEGER unix-nanoseconds token; no floats ever enter a chain
//! payload (house rule, write-witness DEVLOG decision 2).

use crate::json::Value;
use crate::sha256::sha256_hex;
use crate::GENESIS;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

/// The exact fields the chain hash covers (tape.py set; order is irrelevant
/// since canonical() sorts).
fn hash_fields(rec: &Value) -> Option<Value> {
    let mut pairs = Vec::new();
    for k in ["seq", "ts", "measurement", "prev_hash"] {
        pairs.push((k, rec.get(k)?));
    }
    Some(Value::Obj(
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    ))
}

/// sha256 of the canonical JSON of {seq, ts, measurement, prev_hash}.
pub fn record_hash(rec: &Value) -> Option<String> {
    Some(sha256_hex(hash_fields(rec)?.canonical().as_bytes()))
}

/// Last record of an existing tape, or None for missing/empty.
pub fn read_last(path: &Path) -> Result<Option<Value>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    match data.lines().rev().map(str::trim).find(|t| !t.is_empty()) {
        Some(t) => Ok(Some(Value::parse(t).map_err(|e| {
            format!("{}: last line unparsable: {e}", path.display())
        })?)),
        None => Ok(None),
    }
}

/// Append one measurement to a chain file, house envelope style. Returns the
/// completed record.
pub fn append_record(
    path: &Path,
    ts_ns: i64,
    measurement: &Value,
) -> Result<(Value, usize), String> {
    if let Some(p) = path.parent() {
        if !p.as_os_str().is_empty() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
    }
    let last = read_last(path)?;
    let (seq, prev_hash) = match &last {
        Some(l) => {
            let seq = l
                .get("seq")
                .and_then(|v| v.as_u64())
                .ok_or("last record missing numeric seq")?;
            let ph = l
                .get("sha256")
                .and_then(|v| v.as_str())
                .ok_or("last record missing sha256")?;
            (seq + 1, ph.to_string())
        }
        None => (0u64, GENESIS.to_string()),
    };
    let lineno = match &last {
        Some(_) => count_lines(path)? + 1,
        None => 1,
    };
    let mut rec = Value::obj(vec![
        ("seq", Value::num_u(seq)),
        ("ts", Value::num_i(ts_ns)),
        ("measurement", measurement.clone()),
        ("prev_hash", Value::Str(prev_hash)),
        ("sha256", Value::Str(String::new())),
    ]);
    let h = record_hash(&rec).ok_or("internal: hash fields missing")?;
    if let Value::Obj(m) = &mut rec {
        for (k, v) in m.iter_mut() {
            if k == "sha256" {
                *v = Value::Str(h.clone());
            }
        }
    }
    let line = rec.canonical();
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    f.write_all(b"\n").map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    Ok((rec, lineno))
}

fn count_lines(path: &Path) -> Result<usize, String> {
    let data = fs::read_to_string(path).map_err(|e| e.to_string())?;
    Ok(data.lines().filter(|l| !l.trim().is_empty()).count())
}

/// One chain break pinpointed at a line.
#[derive(Debug)]
pub struct TapeError {
    pub line: usize,
    pub error: String,
    pub detail: Option<String>,
}

/// Result of a full chain walk.
#[derive(Debug)]
pub struct TapeReport {
    pub records: usize,
    pub verified: bool,
    pub errors: Vec<TapeError>,
    pub head_seq: Option<u64>,
    pub head_hash: Option<String>,
    pub head_ts_ns: Option<i64>,
}

/// Re-walk a chain file with verify_tape.py semantics: field presence, seq
/// order from 0, prev_hash link, recomputed record hash; pinpoints every
/// break. Shared by the witness leg, prereg ledger checks, and journal
/// `list`.
pub fn verify_chain(path: &Path) -> Result<TapeReport, String> {
    let data = fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut prev_hash = GENESIS.to_string();
    let mut expected_seq: u64 = 0;
    let mut errors = Vec::new();
    let mut records = 0usize;
    let mut head_seq = None;
    let mut head_hash = None;
    let mut head_ts = None;
    for (i, line) in data.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        records += 1;
        let rec = match Value::parse(t) {
            Ok(v) => v,
            Err(e) => {
                errors.push(TapeError {
                    line: i + 1,
                    error: "bad JSON".into(),
                    detail: Some(e),
                });
                continue;
            }
        };
        let missing: Vec<&str> = ["seq", "ts", "measurement", "prev_hash", "sha256"]
            .iter()
            .copied()
            .filter(|k| rec.get(k).is_none())
            .collect();
        if !missing.is_empty() {
            errors.push(TapeError {
                line: i + 1,
                error: "missing fields".into(),
                detail: Some(missing.join(",")),
            });
            continue;
        }
        if let Some(got) = rec.get("seq").and_then(|v| v.as_u64()) {
            if got != expected_seq {
                errors.push(TapeError {
                    line: i + 1,
                    error: "seq out of order".into(),
                    detail: Some(format!("expected {expected_seq} got {got}")),
                });
            }
            expected_seq = got + 1;
            head_seq = Some(got);
        }
        if let Some(ts) = rec.get("ts").and_then(|v| v.as_i64()) {
            head_ts = Some(ts);
        }
        let ph = rec.get("prev_hash").and_then(|v| v.as_str()).unwrap_or("");
        if ph != prev_hash {
            errors.push(TapeError {
                line: i + 1,
                error: "prev_hash link broken".into(),
                detail: Some(format!("expected {prev_hash} got {ph}")),
            });
        }
        let got = rec
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        match record_hash(&rec) {
            Some(want) if want == got => {}
            Some(want) => errors.push(TapeError {
                line: i + 1,
                error: "record hash mismatch".into(),
                detail: Some(format!("recomputed {want} got {got}")),
            }),
            None => errors.push(TapeError {
                line: i + 1,
                error: "hash fields missing".into(),
                detail: None,
            }),
        }
        prev_hash = got.clone();
        head_hash = Some(got);
    }
    Ok(TapeReport {
        records,
        verified: errors.is_empty(),
        errors,
        head_seq,
        head_hash,
        head_ts_ns: head_ts,
    })
}

/// Stream-sha a file for digest pins (kept here so tape readers and the
/// binding layer share one helper surface).
pub fn file_text(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut s = String::new();
    f.read_to_string(&mut s)
        .map_err(|e| format!("{}: {}", path.display(), e))?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("verdict-bind-tape-{}-{name}", std::process::id()));
        let _ = fs::remove_file(&p);
        p
    }
    #[test]
    fn append_then_verify_chain_roundtrip() {
        let p = tmp("c1.jsonl");
        for i in 0..3u64 {
            append_record(
                &p,
                1_767_000_000_000_000_000 + i as i64,
                &Value::obj(vec![
                    ("schema", Value::Str("t/v1".into())),
                    ("i", Value::num_u(i)),
                ]),
            )
            .unwrap();
        }
        let rep = verify_chain(&p).unwrap();
        assert!(
            rep.verified,
            "errors: {:?}",
            rep.errors.iter().map(|e| &e.error).collect::<Vec<_>>()
        );
        assert_eq!(rep.records, 3);
        assert_eq!(rep.head_seq, Some(2));
        let _ = fs::remove_file(&p);
    }
    #[test]
    fn tamper_pinpoints_the_line() {
        let p = tmp("c2.jsonl");
        for i in 0..3i64 {
            append_record(
                &p,
                1_767_000_000_000_000_000 + i,
                &Value::obj(vec![("schema", Value::Str("t/v1".into()))]),
            )
            .unwrap();
        }
        let data = fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = data.lines().collect();
        let mut tampered = lines[0].to_string();
        tampered = tampered.replace("\"t/v1\"", "\"t/v2\"");
        fs::write(&p, format!("{tampered}\n{}\n{}\n", lines[1], lines[2])).unwrap();
        let rep = verify_chain(&p).unwrap();
        assert!(!rep.verified);
        assert_eq!(rep.errors[0].line, 1);
        assert_eq!(rep.errors[0].error, "record hash mismatch");
        let _ = fs::remove_file(&p);
    }
}
