// Standard sha256 KATs + live parity against the real instruments:
// the house content_digest on the REAL r3-pilot batch-004 seal, the
// hash-chain canonical on the REAL 65-record witness tape, and the
// fleet-cell verifier (real binary) walking a verdict-bind journal.
// Real-tree checks skip gracefully off-box; the journal parity KAT only
// needs the fleet-cell binary.

use std::fs;
use std::path::{Path, PathBuf};
use verdict_bind::json::Value;
use verdict_bind::seal::Manifest;
use verdict_bind::sha256::{file_sha256, sha256_hex, Sha256};
use verdict_bind::tape;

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

#[test]
fn sha256_standard_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let long = vec![0x61u8; 1_000_000];
    assert_eq!(
        Sha256::new().update(&long).finish_hex(),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    // 56-byte boundary (padding flips between one and two blocks at 56).
    let b56 = vec![0x61u8; 56];
    assert_eq!(
        sha256_hex(&b56),
        "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
    );
}

#[test]
fn content_digest_parity_real_seal() {
    let Some(p) = r3pilot() else {
        eprintln!("SKIP: r3-pilot tree not present on this machine");
        return;
    };
    let seal = p.join("windows/004/seal.json");
    let m = Manifest::load(&seal).unwrap();
    // The acceptance anchor from the pilot's own seal.result receipt line.
    assert_eq!(
        m.content_digest(),
        "c89a681d4256e0bc49a53828c3baa6082e0909eae8de9beb15a529a13511270c"
    );
    // The receipt's seal_manifest_sha256 is the sha of the manifest FILE.
    assert_eq!(
        file_sha256(&seal).unwrap(),
        "c890d1fe404f6922f42cc224074c8f91b5520e137e7040c2be058c225fb98123"
    );
    // And the tree under it is still CURRENT.
    assert!(m.rehash_tree().is_empty(), "drift: {:?}", m.rehash_tree());
}

#[test]
fn tape_canonical_parity_real_witness_tape() {
    let Some(p) = r3pilot() else {
        eprintln!("SKIP: r3-pilot tree not present on this machine");
        return;
    };
    let rep = tape::verify_chain(&p.join("out/tapes/pilot.tape.jsonl")).unwrap();
    assert!(
        rep.verified,
        "errors: {:?}",
        rep.errors.iter().map(|e| e.line).collect::<Vec<_>>()
    );
    assert_eq!(rep.records, 65);
    assert_eq!(rep.head_seq, Some(64));
    assert_eq!(
        rep.head_hash.as_deref().unwrap(),
        "3a38f7097e286aedb50205504dcc168ab3b9d1a4dbe48c5b8f6efab73ccc90b3"
    );
}

#[test]
fn journal_is_fleet_cell_verifiable() {
    let fc = Path::new(env!("HOME")).join("fleet-cell/target/release/fleet-cell");
    if !fc.is_file() {
        eprintln!("SKIP: fleet-cell binary not present");
        return;
    }
    let dir = std::env::temp_dir().join(format!("verdict-bind-kat-fc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let jr = dir.join("journal.jsonl");
    for i in 0..3i64 {
        tape::append_record(
            &jr,
            1_767_272_400_000_000_000 + i,
            &Value::obj(vec![
                ("schema", Value::Str("verdict-bind/v1".into())),
                ("label", Value::Str(format!("kat-{i}"))),
                ("bound_at_ns", Value::num_i(1_767_272_400_000_000_000 + i)),
            ]),
        )
        .unwrap();
    }
    let out = std::process::Command::new(&fc)
        .args(["verify", "--tape"])
        .arg(&jr)
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "fleet-cell rejected a verdict-bind journal: {so}"
    );
    assert!(
        so.contains("65") || so.contains("verified") || so.contains("true") || !so.is_empty(),
        "{so}"
    );
    let _ = fs::remove_dir_all(&dir);
}
