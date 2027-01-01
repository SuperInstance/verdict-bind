//! Leg re-verification: check a stored binding against the live artifacts.
//!
//! Every leg re-derives what it can from bytes on disk and compares against
//! the binding's pins; any disagreement names the leg. Cross-leg identity
//! (receipt ↔ seal manifest ↔ tape head) is checked too — that is what the
//! P2 AND-gate hand-rolled and what this crate generalizes.
//!
//! Ordering law (first-class): the claim's commit timestamp must PRECEDE
//! the window open. A verdict bound to a claim registered after the window
//! is `P2-VOID-POST-HOC` — rejected with its own exit code (20), never
//! silently demoted to a generic leg failure.

use crate::binding::VerdictBinding;
use crate::json::Value;
use crate::seal::Manifest;
use crate::sha256::file_sha256;
use crate::tape;
use std::path::{Path, PathBuf};

/// Outcome of one leg check.
#[derive(Debug)]
pub struct LegOutcome {
    pub name: &'static str,
    pub ok: bool,
    pub details: Vec<String>,
}

/// Full check report.
#[derive(Debug)]
pub struct Report {
    pub legs: Vec<LegOutcome>,
    /// Artifacts the binding names that could not be read at all.
    pub missing: Vec<String>,
    /// Set when the ordering law is violated (P2-VOID-POST-HOC).
    pub ordering_violation: Option<String>,
    /// Gate verdict recorded by the binding.
    pub verdict: String,
}

impl Report {
    /// Script-gateable exit code. Priority: missing artifacts (cannot
    /// evaluate) > ordering law > any leg integrity failure > ungated /
    /// refuted verdict (binding intact, claim not relayable as fact).
    pub fn exit_code(&self) -> u8 {
        if !self.missing.is_empty() {
            return crate::EXIT_MISSING;
        }
        if self.ordering_violation.is_some() {
            return crate::EXIT_ORDERING;
        }
        if self.legs.iter().any(|l| !l.ok) {
            return crate::EXIT_LEG_FAILED;
        }
        if self.verdict != "VERIFIED" {
            return crate::EXIT_LEG_FAILED;
        }
        crate::EXIT_VERIFIED
    }

    pub fn failed_legs(&self) -> Vec<&'static str> {
        let mut v: Vec<&'static str> = self.legs.iter().filter(|l| !l.ok).map(|l| l.name).collect();
        if self.verdict != "VERIFIED" && !v.contains(&"gate-verdict") {
            v.push("gate-verdict");
        }
        v
    }

    pub fn legs_passed(&self) -> usize {
        self.legs.iter().filter(|l| l.ok).count()
    }
}

/// Optional deep mode: shell out to the sibling instruments when their
/// binaries are discoverable (env override first, then PATH). Absent
/// binaries degrade honestly to a named detail, never a fake pass.
#[derive(Debug, Default)]
pub struct DeepTools {
    pub eval_seal: Option<PathBuf>,
    pub write_witness: Option<PathBuf>,
}

impl DeepTools {
    /// Detect via VERDICT_BIND_EVAL_SEAL / VERDICT_BIND_WRITE_WITNESS, then
    /// PATH lookup. Never panics; absent simply stays None.
    pub fn discover() -> DeepTools {
        DeepTools {
            eval_seal: which("eval-seal", "VERDICT_BIND_EVAL_SEAL"),
            write_witness: which("write-witness", "VERDICT_BIND_WRITE_WITNESS"),
        }
    }
}

fn which(name: &str, env_var: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(env_var) {
        let pb = PathBuf::from(p);
        if is_exec(&pb) {
            return Some(pb);
        }
    }
    let path = std::env::var("PATH").ok()?;
    for dir in path.split(':') {
        let cand = PathBuf::from(dir).join(name);
        if is_exec(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_exec(p: &Path) -> bool {
    let Ok(md) = std::fs::metadata(p) else {
        return false;
    };
    if !md.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Re-verify a binding against live artifacts. `deep == Some` adds the
/// sibling verifiers' own verdicts as extra leg detail.
pub fn check(b: &VerdictBinding, deep: Option<&DeepTools>) -> Report {
    let mut missing: Vec<String> = Vec::new();
    let mut legs: Vec<LegOutcome> = Vec::new();

    // --- window leg: manifest identity + live tree re-hash ----------------
    let mut window = LegOutcome {
        name: "window",
        ok: true,
        details: Vec::new(),
    };
    let manifest_text = match std::fs::read_to_string(&b.window.manifest_path) {
        Ok(t) => Some(t),
        Err(_) => {
            missing.push(b.window.manifest_path.clone());
            window.ok = false;
            window
                .details
                .push(format!("missing: {}", b.window.manifest_path));
            None
        }
    };
    let mut live_manifest: Option<Manifest> = None;
    if let Some(text) = &manifest_text {
        let live_digest = sha_text(text);
        if live_digest != b.window.manifest_sha256 {
            window.ok = false;
            window.details.push(format!(
                "manifest bytes drifted: pinned {} live {live_digest}",
                b.window.manifest_sha256
            ));
        }
        match Manifest::parse(text) {
            Ok(m) => {
                let cd = m.content_digest();
                if cd != b.window.content_digest {
                    window.ok = false;
                    window.details.push(format!(
                        "content_digest drifted: pinned {} live {cd}",
                        b.window.content_digest
                    ));
                }
                if m.sealed_at != b.window.sealed_at
                    || m.root != b.window.root
                    || m.file_count != b.window.file_count
                {
                    window.ok = false;
                    window
                        .details
                        .push("manifest fields differ from binding (swapped manifest?)".into());
                }
                for d in m.rehash_tree() {
                    window.ok = false;
                    window.details.push(match d {
                        crate::seal::Drift::Missing(p) => format!("missing-file: {p}"),
                        crate::seal::Drift::ContentChanged(p) => format!("content-changed: {p}"),
                    });
                }
                live_manifest = Some(m);
            }
            Err(e) => {
                window.ok = false;
                window.details.push(format!("manifest unparsable: {e}"));
            }
        }
    }
    legs.push(window);

    // --- ordering law (uses live window_open when the manifest reads) -----
    let live_open = live_manifest
        .as_ref()
        .map(|m| m.window_open_ns())
        .unwrap_or(b.window.window_open_ns);
    let ordering_violation = if b.claim.commit_ts_ns >= live_open {
        Some(format!(
            "P2-VOID-POST-HOC: claim committed at {} is not before window open {}",
            b.claim.commit_ts, b.window.window_open
        ))
    } else {
        None
    };

    // --- claim leg ---------------------------------------------------------
    let mut claim = LegOutcome {
        name: "claim",
        ok: true,
        details: Vec::new(),
    };
    if b.claim.mode == "ledger" {
        let lp = PathBuf::from(&b.claim.ledger);
        if !lp.exists() {
            missing.push(b.claim.ledger.clone());
            claim.ok = false;
            claim
                .details
                .push(format!("missing ledger: {}", b.claim.ledger));
        } else {
            match tape::verify_chain(&lp) {
                Ok(rep) if !rep.verified => {
                    claim.ok = false;
                    if let Some(e) = rep.errors.first() {
                        claim.details.push(format!(
                            "ledger chain break at line {}: {}",
                            e.line, e.error
                        ));
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    claim.ok = false;
                    claim.details.push(format!("ledger unreadable: {e}"));
                }
            }
            match ledger_record(&lp, b.claim.seq.unwrap_or(u64::MAX)) {
                Ok(rec) => {
                    let hash = rec.get("sha256").and_then(Value::as_str).unwrap_or("");
                    if !b.claim.record_sha256.is_empty() && hash != b.claim.record_sha256 {
                        claim.ok = false;
                        claim.details.push(format!(
                            "record sha differs: pinned {} live {hash}",
                            b.claim.record_sha256
                        ));
                    }
                    let meas = rec.get("measurement");
                    let doc_sha = meas
                        .and_then(|m| m.get("doc_sha256"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let schema = meas
                        .and_then(|m| m.get("schema"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if schema != "prereg-cell/v1" {
                        claim.ok = false;
                        claim.details.push(format!(
                            "ledger record is not a prereg-cell/v1 registration: {schema}"
                        ));
                    }
                    if doc_sha != b.claim.doc_sha256 {
                        claim.ok = false;
                        claim.details.push(format!(
                            "registered doc sha differs: bound {} ledger {doc_sha}",
                            b.claim.doc_sha256
                        ));
                    }
                }
                Err(e) => {
                    claim.ok = false;
                    claim.details.push(e);
                }
            }
        }
    } else {
        let dp = PathBuf::from(&b.claim.doc_path);
        match file_sha256(&dp) {
            Ok(d) if d == b.claim.doc_sha256 => {}
            Ok(d) => {
                claim.ok = false;
                claim.details.push(format!(
                    "claim doc drifted: pinned {} live {d}",
                    b.claim.doc_sha256
                ));
            }
            Err(_) => {
                missing.push(b.claim.doc_path.clone());
                claim.ok = false;
                claim
                    .details
                    .push(format!("missing doc: {}", b.claim.doc_path));
            }
        }
    }
    legs.push(claim);

    // --- witness leg: tape head + chain -----------------------------------
    let mut witness = LegOutcome {
        name: "witness",
        ok: true,
        details: Vec::new(),
    };
    let tp = PathBuf::from(&b.witness.tape_path);
    if !tp.exists() {
        missing.push(b.witness.tape_path.clone());
        witness.ok = false;
        witness
            .details
            .push(format!("missing tape: {}", b.witness.tape_path));
    } else {
        match tape::verify_chain(&tp) {
            Ok(rep) => {
                if !rep.verified {
                    witness.ok = false;
                    if let Some(e) = rep.errors.first() {
                        witness
                            .details
                            .push(format!("tape chain break at line {}: {}", e.line, e.error));
                    }
                }
                if rep.records as u64 != b.witness.records
                    || rep.head_seq != Some(b.witness.head_seq)
                    || rep.head_hash.as_deref() != Some(b.witness.head_sha256.as_str())
                {
                    witness.ok = false;
                    witness.details.push(format!(
                        "tape head differs: bound seq={} hash={} ; live records={} seq={:?} hash={:?}",
                        b.witness.head_seq, b.witness.head_sha256, rep.records, rep.head_seq, rep.head_hash
                    ));
                }
                if let Some(ht) = rep.head_ts_ns {
                    if ht < b.window.sealed_at_ns {
                        witness.ok = false;
                        witness.details.push(format!("tape head (ts {ht}) predates seal ({}) — stream does not cover window close", b.window.sealed_at));
                    }
                }
            }
            Err(e) => {
                witness.ok = false;
                witness.details.push(format!("tape unreadable: {e}"));
            }
        }
    }
    legs.push(witness);

    // --- executor leg: receipt identity + cross-leg bindings --------------
    let mut executor = LegOutcome {
        name: "executor",
        ok: true,
        details: Vec::new(),
    };
    let rp = PathBuf::from(&b.executor.receipt_path);
    match std::fs::read_to_string(&rp) {
        Ok(text) => {
            let live = sha_text(&text);
            if live != b.executor.receipt_sha256 {
                executor.ok = false;
                executor.details.push(format!(
                    "receipt bytes drifted: pinned {} live {live}",
                    b.executor.receipt_sha256
                ));
            }
            match Value::parse(&text) {
                Ok(rv) => {
                    let field =
                        |k: &str| rv.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    if rv.get("exit").and_then(Value::as_i64) != Some(b.executor.exit) {
                        executor.ok = false;
                        executor
                            .details
                            .push("receipt exit differs from binding".into());
                    }
                    if !b.executor.seal_manifest_sha256.is_empty()
                        && field("seal_manifest_sha256") != b.executor.seal_manifest_sha256
                    {
                        executor.ok = false;
                        executor
                            .details
                            .push("receipt seal_manifest_sha256 differs from binding".into());
                    }
                    if !b.executor.in_sha256.is_empty()
                        && field("in_sha256") != b.executor.in_sha256
                    {
                        executor.ok = false;
                        executor
                            .details
                            .push("receipt in_sha256 differs from binding".into());
                    }
                    if !b.executor.prompt_sha256.is_empty()
                        && field("prompt_sha256") != b.executor.prompt_sha256
                    {
                        executor.ok = false;
                        executor
                            .details
                            .push("receipt prompt_sha256 differs from binding".into());
                    }
                    // Cross-leg: the receipt must name THIS seal and THIS head.
                    if !b.executor.seal_manifest_sha256.is_empty()
                        && !field("seal_manifest_sha256").is_empty()
                        && field("seal_manifest_sha256") != b.window.manifest_sha256
                    {
                        executor.ok = false;
                        executor.details.push("receipt does not cite the bound seal manifest (executor↔window cross-leg)".into());
                    }
                    if let Some(hs) = rv.get("tape_head_seq").and_then(Value::as_u64) {
                        if hs != b.witness.head_seq
                            || field("tape_head_sha256") != b.witness.head_sha256
                        {
                            executor.ok = false;
                            executor.details.push(format!("receipt tape head (seq {hs}) does not match bound witness head (seq {}) (executor↔witness cross-leg)", b.witness.head_seq));
                        }
                    }
                    // Cross-leg: in/prompt digests must be the sealed entries.
                    if let Some(m) = &live_manifest {
                        for (suffix, val) in [
                            (".in", b.executor.in_sha256.clone()),
                            (".prompt", b.executor.prompt_sha256.clone()),
                        ] {
                            if val.is_empty() {
                                continue;
                            }
                            match m.entry_sha_by_suffix(suffix) {
                                Some(e) if e.sha256 == val => {}
                                Some(e) => {
                                    executor.ok = false;
                                    executor.details.push(format!(
                                        "sealed *{suffix} entry sha {} != receipt {val}",
                                        e.sha256
                                    ));
                                }
                                None => {
                                    executor.ok = false;
                                    executor.details.push(format!("receipt names a {suffix} digest but the sealed tree has no *{suffix} entry"));
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    executor.ok = false;
                    executor
                        .details
                        .push(format!("receipt JSON unparsable: {e}"));
                }
            }
        }
        Err(_) => {
            missing.push(b.executor.receipt_path.clone());
            executor.ok = false;
            executor
                .details
                .push(format!("missing receipt: {}", b.executor.receipt_path));
        }
    }
    if !b.executor.runner_path.is_empty() {
        match file_sha256(&PathBuf::from(&b.executor.runner_path)) {
            Ok(d) if d == b.executor.runner_sha256 => {}
            Ok(d) => {
                executor.ok = false;
                executor.details.push(format!(
                    "runner drifted: pinned {} live {d}",
                    b.executor.runner_sha256
                ));
            }
            Err(_) => {
                missing.push(b.executor.runner_path.clone());
                executor.ok = false;
                executor
                    .details
                    .push(format!("missing runner: {}", b.executor.runner_path));
            }
        }
    }
    legs.push(executor);

    // --- gate leg: source integrity + consistency with the other legs ----
    let mut gate = LegOutcome {
        name: "gate",
        ok: true,
        details: Vec::new(),
    };
    if b.gate.verdict != "VERIFIED" && b.gate.verdict != "REFUTED" && b.gate.verdict != "UNVERIFIED"
    {
        gate.ok = false;
        gate.details
            .push(format!("illegal gate verdict: {}", b.gate.verdict));
    }
    if !b.gate.source_path.is_empty() {
        match std::fs::read_to_string(&b.gate.source_path) {
            Ok(text) => {
                let live = sha_text(&text);
                if live != b.gate.source_sha256 {
                    gate.ok = false;
                    gate.details.push(format!(
                        "gate source drifted: pinned {} live {live}",
                        b.gate.source_sha256
                    ));
                }
                let drifted = text.lines().any(|l| {
                    l.contains("schema=eval-seal-report") && l.contains("verdict=DRIFTED")
                });
                let current = text.lines().any(|l| {
                    l.contains("schema=eval-seal-report") && l.contains("verdict=CURRENT")
                });
                if drifted {
                    gate.ok = false;
                    gate.details
                        .push("gate source reports eval-seal DRIFTED".into());
                }
                if b.gate.verdict == "VERIFIED" && !current && !drifted {
                    gate.ok = false;
                    gate.details.push(
                        "gate source carries no eval-seal-report verdict line to stand on".into(),
                    );
                }
            }
            Err(_) => {
                missing.push(b.gate.source_path.clone());
                gate.ok = false;
                gate.details
                    .push(format!("missing gate source: {}", b.gate.source_path));
            }
        }
    }
    // P2 AND-gate mechanized: a clean executor exit is a PRECONDITION of a
    // VERIFIED relay — timeout/-15 attempts never bind as fact.
    if b.gate.verdict == "VERIFIED"
        && (b.executor.exit != 0 || b.executor.timeout_flag == Some(true))
    {
        gate.ok = false;
        gate.details.push(format!(
            "AND-gate violated: VERIFIED with executor exit={} timeout={:?}",
            b.executor.exit, b.executor.timeout_flag
        ));
    }
    legs.push(gate);

    // --- deep mode: the instruments' own verifiers, when present ----------
    if let Some(tools) = deep {
        if let (Some(es), Some(root)) = (&tools.eval_seal, manifest_root(b)) {
            match std::process::Command::new(es)
                .arg("verify")
                .arg(root)
                .arg("--manifest")
                .arg(&b.window.manifest_path)
                .output()
            {
                Ok(out) => {
                    let win = legs.iter_mut().find(|l| l.name == "window").unwrap();
                    let code = out.status.code().unwrap_or(-1);
                    let line = String::from_utf8_lossy(&out.stdout)
                        .lines()
                        .find(|l| l.starts_with("RESULT "))
                        .unwrap_or("(no RESULT line)")
                        .to_string();
                    match code {
                        0 => win.details.push(format!("deep eval-seal: {line}")),
                        1 => {
                            win.ok = false;
                            win.details.push(format!("deep eval-seal: {line}"));
                        }
                        _ => win
                            .details
                            .push(format!("deep eval-seal exited {code} (ignored)")),
                    }
                }
                Err(e) => {
                    let win = legs.iter_mut().find(|l| l.name == "window").unwrap();
                    win.details
                        .push(format!("deep eval-seal failed to run: {e}"));
                }
            }
        } else {
            let win = legs.iter_mut().find(|l| l.name == "window").unwrap();
            win.details
                .push("deep: eval-seal binary absent (degraded to in-crate re-hash)".into());
        }
        if let Some(ww) = &tools.write_witness {
            let wit = legs.iter_mut().find(|l| l.name == "witness").unwrap();
            match std::process::Command::new(ww)
                .arg("verify")
                .arg("--tape")
                .arg(&b.witness.tape_path)
                .output()
            {
                Ok(out) => {
                    let code = out.status.code().unwrap_or(-1);
                    if code == 1 {
                        wit.ok = false;
                    }
                    wit.details.push(format!("deep write-witness exit {code}"));
                }
                Err(e) => wit
                    .details
                    .push(format!("deep write-witness failed to run: {e}")),
            }
        } else {
            let wit = legs.iter_mut().find(|l| l.name == "witness").unwrap();
            wit.details
                .push("deep: write-witness binary absent (degraded to in-crate chain walk)".into());
        }
    }

    Report {
        legs,
        missing,
        ordering_violation,
        verdict: b.gate.verdict.clone(),
    }
}

fn manifest_root(b: &VerdictBinding) -> Option<PathBuf> {
    let p = PathBuf::from(&b.window.root);
    if p.is_dir() {
        Some(p)
    } else {
        None
    }
}

/// sha256 of text bytes (binding-layer convenience over sha256_hex).
pub fn sha_text(s: &str) -> String {
    crate::sha256::sha256_hex(s.as_bytes())
}

/// Fetch the ledger record at `seq` (line seq+1 of the chain file).
pub fn ledger_record(ledger: &Path, seq: u64) -> Result<Value, String> {
    let text = tape::file_text(ledger)?;
    let mut seen = 0u64;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let rec = Value::parse(t).map_err(|e| format!("ledger: {e}"))?;
        let rseq = rec
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or("ledger record missing seq")?;
        if rseq == seq {
            return Ok(rec);
        }
        seen += 1;
        let _ = seen;
    }
    Err(format!(
        "ledger {} has no record at seq {seq}",
        ledger.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::tests::fixture_binding;

    #[test]
    fn exit_priority_missing_over_ordering() {
        let mut b = fixture_binding();
        b.window.manifest_path = "/nonexistent/seal.json".into();
        b.claim.commit_ts_ns = i64::MAX; // also ordering-violating
        let rep = check(&b, None);
        assert_eq!(rep.exit_code(), crate::EXIT_MISSING);
    }

    #[test]
    fn ordering_beats_leg_fail() {
        let b = fixture_binding();
        let mut rep = check(&b, None);
        rep.missing.clear();
        rep.ordering_violation = Some("P2-VOID-POST-HOC: test".into());
        assert_eq!(rep.exit_code(), crate::EXIT_ORDERING);
    }

    #[test]
    fn ungated_verdict_is_leg_failed() {
        let mut b = fixture_binding();
        b.gate.verdict = "UNVERIFIED".into();
        b.gate.source_path = String::new();
        b.gate.source_sha256 = String::new();
        let mut rep = check(&b, None);
        // Force everything else green for this semantics test:
        rep.missing.clear();
        for l in &mut rep.legs {
            l.ok = true;
            l.details.clear();
        }
        rep.verdict = b.gate.verdict.clone();
        assert_eq!(rep.exit_code(), crate::EXIT_LEG_FAILED);
        assert!(rep.failed_legs().contains(&"gate-verdict"));
    }
}
