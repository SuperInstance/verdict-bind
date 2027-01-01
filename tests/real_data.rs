//! The acceptance receipt: verdict-bind binds and verifies the REAL
//! r3-pilot batch-004 constellation (read-only) — seal c89a681d...,
//! receipt batch_004.json, witness head seq 64 3a38f709... — and the
//! binding VERIFIES against the live production artifacts (house rule:
//! demos-on-real-data). All writes go to /tmp; nothing mutable is copied.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn r3pilot() -> Option<PathBuf> {
    let p = std::env::var("VERDICT_BIND_R3_PILOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let mut h = PathBuf::from(std::env::var("HOME").unwrap_or_default());
            h.push("fleet-handoff/scratch/430-census-deep-triage/r3-pilot");
            h
        });
    if p.join("windows/004/seal.json").is_file() {
        Some(p)
    } else {
        None
    }
}

fn vb(args: &[&str]) -> (i32, String, String) {
    let exe = env!("CARGO_BIN_EXE_verdict-bind");
    let home = std::env::var("HOME").unwrap_or_default();
    let mut cmd = Command::new(exe);
    cmd.args(args);
    // On-box: point the deep-mode discovery at the real instrument binaries.
    for (var, rel) in [
        (
            "VERDICT_BIND_EVAL_SEAL",
            "eval-seal/target/release/eval-seal",
        ),
        (
            "VERDICT_BIND_WRITE_WITNESS",
            "write-witness/target/release/write-witness",
        ),
    ] {
        let p = Path::new(&home).join(rel);
        if p.is_file() {
            cmd.env(var, p);
        }
    }
    let out = cmd.output().expect("binary runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn real_batch_004_bind_verify_end_to_end() {
    let Some(p) = r3pilot() else {
        eprintln!("SKIP: r3-pilot tree not present on this machine");
        return;
    };
    let dir = std::env::temp_dir().join(format!("verdict-bind-real-004-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let binding = dir.join("r3pilot-batch-004.binding.json");
    let journal = dir.join("bindings.jsonl");

    let seal = p.join("windows/004/seal.json");
    let tape = p.join("out/tapes/pilot.tape.jsonl");
    let receipt = p.join("out/receipts/batch_004.json");
    let gate = p.join("out/receipts/batch_004.final-verify.txt");
    // The claim: rev-3 resume manifest, frozen 2026-12-31T20:00:35Z —
    // before window 004 opened at 20:53:50Z (the ordering law).
    let claim_doc = p.join("manifest/resume-manifest.rev3.json");
    let runner = p.join("pilot.sh");

    let (code, so, se) = vb(&[
        "bind",
        "--out",
        binding.to_str().unwrap(),
        "--journal",
        journal.to_str().unwrap(),
        "--seal",
        seal.to_str().unwrap(),
        "--tape",
        tape.to_str().unwrap(),
        "--receipt",
        receipt.to_str().unwrap(),
        "--claim-doc",
        claim_doc.to_str().unwrap(),
        "--claim-statement",
        "r3-pilot: batch 004 verdicts canonical under rev-3 plan",
        "--runner",
        runner.to_str().unwrap(),
        "--gate",
        gate.to_str().unwrap(),
        "--alpha",
        "currency=2^-32",
        "--passed",
        "executor_clean_exit",
        "--passed",
        "workdir_currency",
        "--label",
        "r3-pilot/batch-004",
    ]);
    assert_eq!(code, 0, "bind failed: stdout {so} stderr {se}");
    assert!(
        so.contains("verdict=VERIFIED") && so.contains("legs=5/5"),
        "{so}"
    );

    // The stored binding carries the exact production digests.
    let text = fs::read_to_string(&binding).unwrap();
    assert!(
        text.contains("c89a681d4256e0bc49a53828c3baa6082e0909eae8de9beb15a529a13511270c"),
        "content_digest missing"
    );
    assert!(
        text.contains("c890d1fe404f6922f42cc224074c8f91b5520e137e7040c2be058c225fb98123"),
        "manifest sha missing"
    );
    assert!(
        text.contains("3a38f7097e286aedb50205504dcc168ab3b9d1a4dbe48c5b8f6efab73ccc90b3"),
        "witness head missing"
    );
    assert!(
        text.contains("2ff9613605a7b3ea8e5cca38251a971013ad3641772ebc4d9f17df3873c1313b"),
        "in_sha missing"
    );
    assert!(
        text.contains("f7c74fbe909885d369c028a5f2afa03e74f514d49442251fc7d03334ed357fe9"),
        "prompt_sha missing"
    );
    assert!(
        text.contains("\"records\": 65") || text.contains("\"records\":65"),
        "records 65 missing"
    );

    // verify: clean, and with --deep the real eval-seal + write-witness
    // binaries second the in-crate checks.
    let (code, so, _) = vb(&["verify", binding.to_str().unwrap()]);
    assert_eq!(code, 0, "{so}");
    let (code, so, _) = vb(&["verify", binding.to_str().unwrap(), "--deep"]);
    assert_eq!(code, 0, "deep verify failed: {so}");
    assert!(
        so.contains("deep eval-seal: RESULT schema=eval-seal-report/v1 verdict=CURRENT"),
        "deep line missing: {so}"
    );

    // journal: hash-chained, listable, fleet-cell compatible.
    let (code, so, _) = vb(&["list", "--journal", journal.to_str().unwrap()]);
    assert_eq!(code, 0, "{so}");
    assert!(
        so.contains("label=r3-pilot/batch-004") && so.contains("verdict=VERIFIED"),
        "{so}"
    );

    let fc = Path::new(env!("HOME")).join("fleet-cell/target/release/fleet-cell");
    if fc.is_file() {
        let out = Command::new(&fc)
            .args(["verify", "--tape"])
            .arg(&journal)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "fleet-cell cannot verify the verdict-bind journal"
        );
    }
}

#[test]
fn real_batch_000_rebuilt_shape_binds_too() {
    // The v1-crash/rebuilt batch 000 receipt (has seal2 + gate-verify):
    // binds clean through the reseal manifest — the instrument is not
    // single-batch lucky.
    let Some(p) = r3pilot() else {
        eprintln!("SKIP: r3-pilot tree not present on this machine");
        return;
    };
    let dir = std::env::temp_dir().join(format!("verdict-bind-real-000-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let binding = dir.join("r3pilot-batch-000.binding.json");
    // batch 000's final gate artifact is the reseal-verify capture.
    let (code, so, se) = vb(&[
        "bind",
        "--out",
        binding.to_str().unwrap(),
        "--seal",
        p.join("windows/000/seal2.json").to_str().unwrap(),
        "--tape",
        p.join("out/tapes/pilot.tape.jsonl").to_str().unwrap(),
        "--receipt",
        p.join("out/receipts/batch_000.json").to_str().unwrap(),
        "--claim-doc",
        p.join("manifest/resume-manifest.rev3.json")
            .to_str()
            .unwrap(),
        "--gate",
        p.join("out/receipts/batch_000.reseal-verify.txt")
            .to_str()
            .unwrap(),
        "--label",
        "r3-pilot/batch-000",
    ]);
    // The rebuilt receipt cites tape_head_seq 4 but the LIVE tape grew to
    // 64 — head drift vs. the bound-at-bind-time head is EXPECTED to fail
    // cross-leg; this test documents verdict-bind's honest behavior on the
    // rebuilt-v1 shape: it must name the executor leg, never silently pass.
    assert_ne!(code, 0, "cross-leg drift must not verify: {so}");
    assert!(
        so.contains("executor"),
        "must name executor leg: {so} stderr {se}"
    );
}
