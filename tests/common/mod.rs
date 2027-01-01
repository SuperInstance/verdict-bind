//! Shared synthetic-fixture builders for the integration tests. Everything
//! lives under /tmp; the real pilot tree is only ever READ (real_data.rs).
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use verdict_bind::json::Value;
use verdict_bind::seal::{Entry, Manifest, MANIFEST_SCHEMA};
use verdict_bind::sha256::{file_sha256, sha256_hex};
use verdict_bind::tape;

pub fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("verdict-bind-it-{}-{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

pub fn write(path: &Path, bytes: &[u8]) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

/// A sealed window tree: files + eval-seal-manifest/v1 (excludes the seal
/// itself, same as the r3 harness). `open_ns` is the first-write anchor.
pub fn build_window(
    dir: &Path,
    files: &[(&str, &[u8])],
    open_ns: i64,
    sealed_at: &str,
    sealed_ns: i64,
) -> PathBuf {
    let mut entries = Vec::new();
    for (i, (name, bytes)) in files.iter().enumerate() {
        let p = dir.join(name);
        write(&p, bytes);
        entries.push(Entry {
            path: name.to_string(),
            kind: "file".into(),
            bytes: bytes.len() as u64,
            mtime_ns: open_ns + i as i64 * 1_000_000_000,
            sha256: sha256_hex(bytes),
            target: String::new(),
        });
    }
    entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let file_count = entries.len() as u64;
    let total_bytes = entries.iter().map(|e| e.bytes).sum();
    let m = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        sealed_at: sealed_at.into(),
        root: dir.to_string_lossy().to_string(),
        file_count,
        total_bytes,
        excludes: vec!["seal.json".into()],
        entries,
    };
    let seal_path = dir.join("seal.json");
    m.save(&seal_path).unwrap();
    let _ = sealed_ns;
    seal_path
}

/// A write-witness-shaped tape: `ops` events ending `end_ns` (>= seal time).
pub fn build_tape(path: &Path, events: &[(i64, &str)], seal_sha: &str) -> (u64, String, i64) {
    let _ = fs::remove_file(path);
    let mut last = (0u64, String::new(), 0i64);
    for (i, (ts, p)) in events.iter().enumerate() {
        let rec = tape::append_record(
            path,
            *ts,
            &Value::obj(vec![
                ("schema", Value::Str("write-witness/v1".into())),
                (
                    "op",
                    Value::Str(
                        if i + 1 == events.len() {
                            "close_write"
                        } else {
                            "create"
                        }
                        .into(),
                    ),
                ),
                ("path", Value::Str(p.to_string())),
                (
                    "sha256",
                    Value::Str(if i + 1 == events.len() {
                        seal_sha.to_string()
                    } else {
                        sha256_hex(p.as_bytes())
                    }),
                ),
            ]),
        )
        .unwrap();
        last = (
            rec.0.get("seq").and_then(Value::as_u64).unwrap(),
            rec.0
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap()
                .to_string(),
            *ts,
        );
    }
    last
}

/// A prereg-shaped ledger with one registration at `reg_ts`.
pub fn build_ledger(path: &Path, reg_ts: i64, doc_path: &str, doc_sha: &str) -> (u64, String) {
    let _ = fs::remove_file(path);
    let (rec, _) = tape::append_record(
        path,
        reg_ts,
        &Value::obj(vec![
            ("schema", Value::Str("prereg-cell/v1".into())),
            ("doc_path", Value::Str(doc_path.to_string())),
            ("doc_sha256", Value::Str(doc_sha.to_string())),
        ]),
    )
    .unwrap();
    (
        rec.get("seq").and_then(Value::as_u64).unwrap(),
        rec.get("sha256")
            .and_then(Value::as_str)
            .unwrap()
            .to_string(),
    )
}

/// An r3pilot-shaped batch receipt (sorted keys like the real ones).
pub fn build_receipt(
    path: &Path,
    seal_manifest_sha: &str,
    in_sha: &str,
    prompt_sha: &str,
    head_seq: u64,
    head_sha: &str,
    exit: i64,
) {
    let v = Value::obj(vec![
        ("schema", Value::Str("r3pilot-batch-receipt/v1".into())),
        ("batch", Value::Str("000".into())),
        ("exit", Value::num_i(exit)),
        ("timeout_flag", Value::Bool(exit != 0)),
        ("in_sha256", Value::Str(in_sha.to_string())),
        ("prompt_sha256", Value::Str(prompt_sha.to_string())),
        (
            "seal_manifest_sha256",
            Value::Str(seal_manifest_sha.to_string()),
        ),
        ("tape_head_seq", Value::num_u(head_seq)),
        ("tape_head_sha256", Value::Str(head_sha.to_string())),
    ]);
    write(path, v.canonical().as_bytes());
}

/// A gate artifact line in eval-seal verify shape.
pub fn build_gate(path: &Path, drifted: bool) {
    let line = if drifted {
        "RESULT schema=eval-seal-report/v1 verdict=DRIFTED findings=1 stragglers=0 sealed_at=2026-01-01T00:00:00.000000000Z checked_at=2026-01-01T00:10:00.000000000Z\n"
    } else {
        "RESULT schema=eval-seal-report/v1 verdict=CURRENT findings=0 stragglers=0 sealed_at=2026-01-01T00:00:00.000000000Z checked_at=2026-01-01T00:10:00.000000000Z\n"
    };
    write(path, line.as_bytes());
}

pub fn manifest_sha(seal_path: &Path) -> String {
    file_sha256(seal_path).unwrap()
}

/// Run the verdict-bind binary; returns (code, stdout, stderr).
pub fn vb<A: AsRef<std::ffi::OsStr>>(args: &[A]) -> (i32, String, String) {
    let exe = env!("CARGO_BIN_EXE_verdict-bind");
    let out = Command::new(exe).args(args).output().expect("binary runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}
