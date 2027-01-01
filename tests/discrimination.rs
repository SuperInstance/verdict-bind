//! CLI-level discrimination tests on synthetic fixtures: exit codes and
//! named legs for every failure mode verdict-bind exists to catch.

mod common;
use common::*;
use std::fs;
use verdict_bind::sha256::sha256_hex;

/// Base timestamps: claim 10:00, window opens 12:00, seals 13:00 (UTC;
/// 2026-01-01 = unix 1_767_225_600s).
const CLAIM_NS: i64 = 1_767_261_600_000_000_000; // 10:00
const OPEN_NS: i64 = 1_767_268_800_000_000_000; // 12:00
const SEALED: &str = "2026-01-01T13:00:00.000000000Z";
const SEALED_NS: i64 = 1_767_272_400_000_000_000;
const HEAD_TS: i64 = 1_767_272_400_100_000_000;

struct World {
    seal: std::path::PathBuf,
    tape: std::path::PathBuf,
    receipt: std::path::PathBuf,
    ledger: std::path::PathBuf,
    gate: std::path::PathBuf,
    doc: std::path::PathBuf,
    win: std::path::PathBuf,
    head_seq: u64,
    head_sha: String,
}

fn world(tag: &str) -> World {
    let dir = tmpdir(tag);
    let win = dir.join("window");
    let in_sha = sha256_hex(b"input rows\n");
    let prompt_sha = sha256_hex(b"classify each row\n");
    let seal = build_window(
        &win,
        &[
            ("batch.in", b"input rows\n"),
            ("batch.prompt", b"classify each row\n"),
            ("out.md", b"row1 | MODERNIZE | because\n"),
            ("verdicts.tsv", b"row1\tMODERNIZE\n"),
        ],
        OPEN_NS,
        SEALED,
        SEALED_NS,
    );
    let msha = manifest_sha(&seal);
    let tape_path = dir.join("tape.jsonl");
    let (head_seq, head_sha, _) = build_tape(
        &tape_path,
        &[
            (OPEN_NS, "batch.in"),
            (OPEN_NS + 5_000_000_000, "out.md"),
            (SEALED_NS, "out.md"),
            (HEAD_TS, "seal.json"),
        ],
        &msha,
    );
    let receipt = dir.join("receipt.json");
    build_receipt(
        &receipt,
        &msha,
        &in_sha,
        &prompt_sha,
        head_seq,
        &head_sha,
        0,
    );
    let ledger = dir.join("prereg.jsonl");
    let doc = dir.join("design.md");
    write(&doc, b"hypothesis: rev3 plan wins\n");
    build_ledger(
        &ledger,
        CLAIM_NS,
        "design.md",
        &sha256_hex(b"hypothesis: rev3 plan wins\n"),
    );
    let gate = dir.join("gate.txt");
    build_gate(&gate, false);
    World {
        seal,
        tape: tape_path,
        receipt,
        ledger,
        gate,
        doc,
        win,
        head_seq,
        head_sha,
    }
}

fn bind_args(w: &World, out: &str, extra: &[&str]) -> Vec<String> {
    let mut v = vec![
        "bind".to_string(),
        "--out".into(),
        out.to_string(),
        "--seal".into(),
        w.seal.to_string_lossy().to_string(),
        "--tape".into(),
        w.tape.to_string_lossy().to_string(),
        "--receipt".into(),
        w.receipt.to_string_lossy().to_string(),
        "--claim-ledger".into(),
        w.ledger.to_string_lossy().to_string(),
        "--claim-seq".into(),
        "0".into(),
        "--gate".into(),
        w.gate.to_string_lossy().to_string(),
    ];
    v.extend(extra.iter().map(|s| s.to_string()));
    v
}

#[test]
fn happy_path_bind_verify_list() {
    let w = world("happy");
    let out = w.win.parent().unwrap().join("bind.json");
    let jr = w.win.parent().unwrap().join("journal.jsonl");
    let (code, so, se) = vb(&bind_args(
        &w,
        out.to_str().unwrap(),
        &["--journal", jr.to_str().unwrap(), "--label", "synth-000"],
    ));
    assert_eq!(code, 0, "stdout {so} stderr {se}");
    assert!(
        so.contains("RESULT schema=verdict-bind/v1")
            && so.contains("verdict=VERIFIED")
            && so.contains("legs=5/5"),
        "{so}"
    );
    // Round trip: stored binding verifies clean; journal lists it.
    let (code, so, _) = vb(&["verify", out.to_str().unwrap()]);
    assert_eq!(code, 0, "{so}");
    let (code, so, _) = vb(&["list", "--journal", jr.to_str().unwrap()]);
    assert_eq!(code, 0, "{so}");
    assert!(
        so.contains("BIND seq=0")
            && so.contains("label=synth-000")
            && so.contains("verdict=VERIFIED"),
        "{so}"
    );
}

#[test]
fn ordering_law_rejects_post_hoc_claim_with_exit20() {
    // Registration recorded AFTER the window opened: the P2-VOID-POST-HOC
    // discriminator must fire with its own exit code and write nothing.
    let dir = tmpdir("ordering");
    let w = world("ordering-base");
    let ledger = dir.join("late.jsonl");
    build_ledger(
        &ledger,
        OPEN_NS + 60_000_000_000,
        "design.md",
        &sha256_hex(b"hypothesis: rev3 plan wins\n"),
    );
    let out = dir.join("bind.json");
    let mut args = bind_args(&w, out.to_str().unwrap(), &[]);
    // Swap the claim to the late ledger.
    let li = args.iter().position(|a| a == "--claim-ledger").unwrap();
    args[li + 1] = ledger.to_string_lossy().to_string();
    let (code, so, se) = vb(&args);
    assert_eq!(code, 20, "stdout {so} stderr {se}");
    assert!(se.contains("P2-VOID-POST-HOC"), "stderr {se}");
    assert!(
        !out.exists(),
        "no binding may be written for a post-hoc claim"
    );
    // Same law through doc mode with an explicit post-open --claim-ts.
    let (code, _, se) = vb(&[
        "bind",
        "--out",
        dir.join("b2.json").to_str().unwrap(),
        "--seal",
        w.seal.to_str().unwrap(),
        "--tape",
        w.tape.to_str().unwrap(),
        "--receipt",
        w.receipt.to_str().unwrap(),
        "--claim-doc",
        w.doc.to_str().unwrap(),
        "--claim-ts",
        "2026-01-01T12:30:00.000000000Z",
    ]);
    assert_eq!(code, 20, "stderr {se}");
    assert!(se.contains("P2-VOID-POST-HOC"));
}

#[test]
fn drift_in_sealed_file_names_the_window_leg() {
    let w = world("drift");
    let out = w.win.parent().unwrap().join("bind.json");
    let (code, _, _) = vb(&bind_args(&w, out.to_str().unwrap(), &[]));
    assert_eq!(code, 0);
    // A straggler rewrite after the binding — exactly the 430-r2 shape.
    fs::write(
        w.win.join("out.md"),
        b"row1 | MODERNIZE | because\nrow2 | MODERNIZE | too\n",
    )
    .unwrap();
    let (code, so, _) = vb(&["verify", out.to_str().unwrap()]);
    assert_eq!(code, 10, "{so}");
    assert!(
        so.contains("LEG window FAIL") && so.contains("content-changed: out.md"),
        "{so}"
    );
    assert!(
        so.contains("LEG witness ok"),
        "window drift must not misname others: {so}"
    );
    assert!(so.contains("failed=window"), "{so}");
}

#[test]
fn truncated_tape_names_the_witness_leg() {
    let w = world("trunc");
    let out = w.win.parent().unwrap().join("bind.json");
    let (code, _, _) = vb(&bind_args(&w, out.to_str().unwrap(), &[]));
    assert_eq!(code, 0);
    // Roll the stream back behind the bound head (lost tail record).
    let text = fs::read_to_string(&w.tape).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    fs::write(
        &w.tape,
        format!("{}\n", lines[..lines.len() - 1].join("\n")),
    )
    .unwrap();
    let (code, so, _) = vb(&["verify", out.to_str().unwrap()]);
    assert_eq!(code, 10, "{so}");
    assert!(
        so.contains("LEG witness FAIL") && so.contains("tape head differs"),
        "{so}"
    );
    assert!(so.contains("LEG window ok"), "{so}");
}

#[test]
fn tampered_ledger_names_the_claim_leg() {
    let w = world("ledger");
    let out = w.win.parent().unwrap().join("bind.json");
    let (code, _, _) = vb(&bind_args(&w, out.to_str().unwrap(), &[]));
    assert_eq!(code, 0);
    // One hex digit of the registered doc sha flipped: chain walk catches it
    // at the exact line (the payload sits inside the envelope hash).
    let text = fs::read_to_string(&w.ledger).unwrap();
    let sha = sha256_hex(b"hypothesis: rev3 plan wins\n");
    let head = &sha[0..8];
    let mut bad = head.to_string();
    bad.replace_range(0..1, if head.starts_with('a') { "b" } else { "a" });
    assert!(
        text.contains(head),
        "fixture: ledger must carry the doc sha"
    );
    fs::write(&w.ledger, text.replace(head, &bad)).unwrap();
    let (code, so, _) = vb(&["verify", out.to_str().unwrap()]);
    assert_eq!(code, 10, "{so}");
    assert!(
        so.contains("LEG claim FAIL") && so.contains("ledger chain break"),
        "{so}"
    );
}

#[test]
fn tampered_journal_fails_list() {
    let w = world("journal");
    let jr = w.win.parent().unwrap().join("journal.jsonl");
    for i in 0..2 {
        let out = w.win.parent().unwrap().join(format!("b{i}.json"));
        let (code, _, se) = vb(&bind_args(
            &w,
            out.to_str().unwrap(),
            &[
                "--journal",
                jr.to_str().unwrap(),
                "--label",
                &format!("l{i}"),
            ],
        ));
        assert_eq!(code, 0, "{se}");
    }
    let text = fs::read_to_string(&jr).unwrap();
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut t = lines[0].clone();
    // Single-character payload edit — chain hash must pinpoint line 1.
    t = t.replace("synth", "sxnth").replace("l0", "lx");
    fs::write(&jr, format!("{}\n", [t, lines[1].clone()].join("\n"))).unwrap();
    let (code, so, _) = vb(&["list", "--journal", jr.to_str().unwrap()]);
    assert_eq!(code, 10, "{so}");
    assert!(
        so.contains("verified=false") && so.contains("line 1"),
        "{so}"
    );
}

#[test]
fn missing_artifact_exit30() {
    let dir = tmpdir("missing");
    let (code, so, se) = vb(&[
        "bind",
        "--out",
        dir.join("b.json").to_str().unwrap(),
        "--seal",
        dir.join("nope.json").to_str().unwrap(),
        "--tape",
        dir.join("nope.jsonl").to_str().unwrap(),
        "--receipt",
        dir.join("nope2.json").to_str().unwrap(),
        "--claim-doc",
        dir.join("nope.md").to_str().unwrap(),
    ]);
    assert_eq!(code, 30, "stdout {so} stderr {se}");
    assert!(se.contains("MISSING"), "stderr {se}");
    assert!(so.contains("exit=30"), "{so}");
}

#[test]
fn and_gate_contradiction_names_the_gate_leg() {
    // P2-READY §3 fix-list #1: an attempt with a dirty executor exit may
    // NEVER bind VERIFIED, whatever the check-level lines claim.
    let dir = tmpdir("andgate");
    let w = world("andgate-base");
    let msha = manifest_sha(&w.seal);
    let receipt = dir.join("receipt-timeout.json");
    build_receipt(
        &receipt,
        &msha,
        &sha256_hex(b"input rows\n"),
        &sha256_hex(b"classify each row\n"),
        w.head_seq,
        &w.head_sha,
        -15,
    );
    let out = dir.join("bind.json");
    let mut args = bind_args(&w, out.to_str().unwrap(), &[]);
    let ri = args.iter().position(|a| a == "--receipt").unwrap();
    args[ri + 1] = receipt.to_string_lossy().to_string();
    let (code, so, _) = vb(&args);
    assert_eq!(code, 10, "{so}");
    assert!(
        so.contains("LEG gate FAIL") && so.contains("AND-gate violated"),
        "{so}"
    );
    assert!(!out.exists(), "contradicted binding must not be recorded");
}

#[test]
fn unverified_until_gated_still_records_the_binding() {
    // A sound-but-ungated bind: legs green, verdict UNVERIFIED -> exit 10
    // naming gate-verdict, but the binding+journal ARE written (the
    // UNVERIFIED-until-gated posture; rebind after the final gate closes).
    let dir = tmpdir("ungated");
    let w = world("ungated-base");
    let out = dir.join("bind.json");
    let jr = dir.join("journal.jsonl");
    let mut args = bind_args(
        &w,
        out.to_str().unwrap(),
        &["--journal", jr.to_str().unwrap()],
    );
    // Drop --gate (and its value) to bind pre-gate.
    let gi = args.iter().position(|a| a == "--gate").unwrap();
    args.remove(gi + 1);
    args.remove(gi);
    let (code, so, _) = vb(&args);
    assert_eq!(code, 10, "{so}");
    assert!(
        so.contains("failed=gate-verdict") && so.contains("legs=5/5"),
        "{so}"
    );
    assert!(out.exists() && jr.exists());
    // Once the final gate exists, the bind relays clean.
    let out2 = dir.join("bind2.json");
    let (code, so, _) = vb(&bind_args(&w, out2.to_str().unwrap(), &[]));
    assert_eq!(code, 0, "{so}");
}

#[test]
fn drifted_gate_source_names_the_gate_leg() {
    let w = world("driftgate");
    let out = w.win.parent().unwrap().join("bind.json");
    let (code, _, _) = vb(&bind_args(&w, out.to_str().unwrap(), &[]));
    assert_eq!(code, 0);
    // The quiet-window re-verify came back DRIFTED after the bind.
    build_gate(&w.gate, true);
    let (code, so, _) = vb(&["verify", out.to_str().unwrap()]);
    assert_eq!(code, 10, "{so}");
    assert!(
        so.contains("LEG gate FAIL") && (so.contains("drifted") || so.contains("DRIFTED")),
        "{so}"
    );
}

#[test]
fn receipt_crossleg_failure_at_bind() {
    // A receipt citing a DIFFERENT seal manifest than the bound window:
    // cross-leg identity fails and nothing is written.
    let dir = tmpdir("crossleg");
    let w = world("crossleg-base");
    let receipt = dir.join("receipt-foreign.json");
    build_receipt(
        &receipt,
        &"f".repeat(64),
        &sha256_hex(b"input rows\n"),
        &sha256_hex(b"classify each row\n"),
        w.head_seq,
        &w.head_sha,
        0,
    );
    let out = dir.join("bind.json");
    let mut args = bind_args(&w, out.to_str().unwrap(), &[]);
    let ri = args.iter().position(|a| a == "--receipt").unwrap();
    args[ri + 1] = receipt.to_string_lossy().to_string();
    let (code, so, _) = vb(&args);
    assert_eq!(code, 10, "{so}");
    assert!(
        so.contains("LEG executor FAIL") && so.contains("does not cite the bound seal manifest"),
        "{so}"
    );
    assert!(!out.exists());
}
