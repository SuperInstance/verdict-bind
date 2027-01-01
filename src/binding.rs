//! The `verdict-bind/v1` document: a verdict bound to its evidence chain.
//!
//! Five legs, each pinned by digest to an on-disk artifact produced by a
//! sibling instrument:
//!
//! - `claim`    — prereg reference (ledger mode: chain-witnessed registration
//!   record; doc mode: sha-pinned document with a binder-recorded commit ts),
//! - `window`   — eval-seal manifest (`eval-seal-manifest/v1`) digests,
//! - `witness`  — write-witness tape head (records + head hash),
//! - `executor` — batch receipt identity (exit, in/prompt shas, seal+tape
//!   cross-references),
//! - `gate`     — the gate result over those legs (VERIFIED/REFUTED/
//!   UNVERIFIED + reason + recorded alphas).
//!
//! JSON (de)serialization is hand-rolled in house style (no serde): schema
//! first key, insertion order on write, lenient-but-strict-required parse.

use crate::json::Value;
use crate::SCHEMA;

/// Claim leg: the preregistered hypothesis the verdict answers.
#[derive(Clone, Debug, PartialEq)]
pub struct ClaimLeg {
    /// "ledger" (chain-witnessed prereg record) or "doc" (sha-pinned doc,
    /// binder-recorded commit timestamp).
    pub mode: String,
    pub doc_path: String,
    pub doc_sha256: String,
    pub commit_ts: String,
    pub commit_ts_ns: i64,
    pub statement: String,
    pub ledger: String,
    pub seq: Option<u64>,
    pub record_sha256: String,
}

/// Window leg: the sealed evaluation window.
#[derive(Clone, Debug, PartialEq)]
pub struct WindowLeg {
    pub manifest_path: String,
    pub manifest_sha256: String,
    pub content_digest: String,
    pub root: String,
    pub sealed_at: String,
    pub sealed_at_ns: i64,
    pub window_open: String,
    pub window_open_ns: i64,
    pub file_count: u64,
    pub total_bytes: u64,
}

/// Witness leg: the write-stream tape head at bind time.
#[derive(Clone, Debug, PartialEq)]
pub struct WitnessLeg {
    pub tape_path: String,
    pub records: u64,
    pub head_seq: u64,
    pub head_sha256: String,
    pub head_ts_ns: i64,
}

/// Executor leg: the receipt the runner emitted for this attempt.
#[derive(Clone, Debug, PartialEq)]
pub struct ExecutorLeg {
    pub receipt_path: String,
    pub receipt_sha256: String,
    pub exit: i64,
    pub timeout_flag: Option<bool>,
    pub in_sha256: String,
    pub prompt_sha256: String,
    pub seal_manifest_sha256: String,
    pub tape_head_seq: Option<u64>,
    pub tape_head_sha256: String,
    pub runner_path: String,
    pub runner_sha256: String,
}

/// Gate leg: the decision recorded over the other four legs. verdict-bind
/// records and re-verifies gate OUTPUTS; it never computes e-values or
/// alpha policy itself (that is fleet-evidence / the runner's job).
#[derive(Clone, Debug, PartialEq)]
pub struct GateLeg {
    pub source_path: String,
    pub source_sha256: String,
    /// VERIFIED | REFUTED | UNVERIFIED
    pub verdict: String,
    pub reason: String,
    pub alphas: Vec<(String, String)>,
    pub passed: Vec<String>,
    pub failed: Vec<String>,
}

/// A verdict bound to its evidence chain.
#[derive(Clone, Debug, PartialEq)]
pub struct VerdictBinding {
    pub label: String,
    pub bound_at: String,
    pub bound_at_ns: i64,
    pub binder_version: String,
    pub claim: ClaimLeg,
    pub window: WindowLeg,
    pub witness: WitnessLeg,
    pub executor: ExecutorLeg,
    pub gate: GateLeg,
}

impl VerdictBinding {
    /// Serialize to the `verdict-bind/v1` JSON value (schema first).
    pub fn to_value(&self) -> Value {
        let claim = Value::obj(vec![
            ("mode", Value::Str(self.claim.mode.clone())),
            ("doc_path", Value::Str(self.claim.doc_path.clone())),
            ("doc_sha256", Value::Str(self.claim.doc_sha256.clone())),
            ("commit_ts", Value::Str(self.claim.commit_ts.clone())),
            ("commit_ts_ns", Value::num_i(self.claim.commit_ts_ns)),
            ("statement", Value::Str(self.claim.statement.clone())),
            ("ledger", Value::Str(self.claim.ledger.clone())),
            ("seq", self.claim.seq.map_or(Value::Null, Value::num_u)),
            (
                "record_sha256",
                Value::Str(self.claim.record_sha256.clone()),
            ),
        ]);
        let window = Value::obj(vec![
            (
                "manifest_path",
                Value::Str(self.window.manifest_path.clone()),
            ),
            (
                "manifest_sha256",
                Value::Str(self.window.manifest_sha256.clone()),
            ),
            (
                "content_digest",
                Value::Str(self.window.content_digest.clone()),
            ),
            ("root", Value::Str(self.window.root.clone())),
            ("sealed_at", Value::Str(self.window.sealed_at.clone())),
            ("sealed_at_ns", Value::num_i(self.window.sealed_at_ns)),
            ("window_open", Value::Str(self.window.window_open.clone())),
            ("window_open_ns", Value::num_i(self.window.window_open_ns)),
            ("file_count", Value::num_u(self.window.file_count)),
            ("total_bytes", Value::num_u(self.window.total_bytes)),
        ]);
        let witness = Value::obj(vec![
            ("tape_path", Value::Str(self.witness.tape_path.clone())),
            ("records", Value::num_u(self.witness.records)),
            ("head_seq", Value::num_u(self.witness.head_seq)),
            ("head_sha256", Value::Str(self.witness.head_sha256.clone())),
            ("head_ts_ns", Value::num_i(self.witness.head_ts_ns)),
        ]);
        let executor = Value::obj(vec![
            (
                "receipt_path",
                Value::Str(self.executor.receipt_path.clone()),
            ),
            (
                "receipt_sha256",
                Value::Str(self.executor.receipt_sha256.clone()),
            ),
            ("exit", Value::num_i(self.executor.exit)),
            (
                "timeout_flag",
                self.executor.timeout_flag.map_or(Value::Null, Value::Bool),
            ),
            ("in_sha256", Value::Str(self.executor.in_sha256.clone())),
            (
                "prompt_sha256",
                Value::Str(self.executor.prompt_sha256.clone()),
            ),
            (
                "seal_manifest_sha256",
                Value::Str(self.executor.seal_manifest_sha256.clone()),
            ),
            (
                "tape_head_seq",
                self.executor
                    .tape_head_seq
                    .map_or(Value::Null, Value::num_u),
            ),
            (
                "tape_head_sha256",
                Value::Str(self.executor.tape_head_sha256.clone()),
            ),
            ("runner_path", Value::Str(self.executor.runner_path.clone())),
            (
                "runner_sha256",
                Value::Str(self.executor.runner_sha256.clone()),
            ),
        ]);
        let alphas = Value::Arr(
            self.gate
                .alphas
                .iter()
                .map(|(k, v)| Value::Arr(vec![Value::Str(k.clone()), Value::Str(v.clone())]))
                .collect(),
        );
        let gate = Value::obj(vec![
            ("source_path", Value::Str(self.gate.source_path.clone())),
            ("source_sha256", Value::Str(self.gate.source_sha256.clone())),
            ("verdict", Value::Str(self.gate.verdict.clone())),
            ("reason", Value::Str(self.gate.reason.clone())),
            ("alphas", alphas),
            (
                "passed",
                Value::Arr(self.gate.passed.iter().cloned().map(Value::Str).collect()),
            ),
            (
                "failed",
                Value::Arr(self.gate.failed.iter().cloned().map(Value::Str).collect()),
            ),
        ]);
        Value::obj(vec![
            ("schema", Value::Str(SCHEMA.into())),
            ("label", Value::Str(self.label.clone())),
            ("bound_at", Value::Str(self.bound_at.clone())),
            ("bound_at_ns", Value::num_i(self.bound_at_ns)),
            ("binder_version", Value::Str(self.binder_version.clone())),
            ("claim", claim),
            ("window", window),
            ("witness", witness),
            ("executor", executor),
            ("gate", gate),
        ])
    }

    /// Parse a stored binding. Required fields must be present; optional
    /// string fields default to empty, `seq`-shaped fields to None.
    pub fn from_value(v: &Value) -> Result<VerdictBinding, String> {
        let schema = req_str(v, "schema")?;
        if schema != SCHEMA {
            return Err(format!("not a {SCHEMA}: got {schema}"));
        }
        let sub = |k: &str| -> Result<&Value, String> {
            v.get(k).ok_or_else(|| format!("binding missing leg {k}"))
        };
        let claim_s = sub("claim")?;
        let claim = ClaimLeg {
            mode: req_str(claim_s, "mode")?,
            doc_path: req_str(claim_s, "doc_path")?,
            doc_sha256: req_str(claim_s, "doc_sha256")?,
            commit_ts: req_str(claim_s, "commit_ts")?,
            commit_ts_ns: req_i64(claim_s, "commit_ts_ns")?,
            statement: opt_str(claim_s, "statement"),
            ledger: opt_str(claim_s, "ledger"),
            seq: claim_s.get("seq").and_then(Value::as_u64),
            record_sha256: opt_str(claim_s, "record_sha256"),
        };
        let win_s = sub("window")?;
        let window = WindowLeg {
            manifest_path: req_str(win_s, "manifest_path")?,
            manifest_sha256: req_str(win_s, "manifest_sha256")?,
            content_digest: req_str(win_s, "content_digest")?,
            root: req_str(win_s, "root")?,
            sealed_at: req_str(win_s, "sealed_at")?,
            sealed_at_ns: req_i64(win_s, "sealed_at_ns")?,
            window_open: req_str(win_s, "window_open")?,
            window_open_ns: req_i64(win_s, "window_open_ns")?,
            file_count: req_u64(win_s, "file_count")?,
            total_bytes: req_u64(win_s, "total_bytes")?,
        };
        let wit_s = sub("witness")?;
        let witness = WitnessLeg {
            tape_path: req_str(wit_s, "tape_path")?,
            records: req_u64(wit_s, "records")?,
            head_seq: req_u64(wit_s, "head_seq")?,
            head_sha256: req_str(wit_s, "head_sha256")?,
            head_ts_ns: req_i64(wit_s, "head_ts_ns")?,
        };
        let exe_s = sub("executor")?;
        let executor = ExecutorLeg {
            receipt_path: req_str(exe_s, "receipt_path")?,
            receipt_sha256: req_str(exe_s, "receipt_sha256")?,
            exit: req_i64(exe_s, "exit")?,
            timeout_flag: exe_s.get("timeout_flag").and_then(Value::as_bool),
            in_sha256: opt_str(exe_s, "in_sha256"),
            prompt_sha256: opt_str(exe_s, "prompt_sha256"),
            seal_manifest_sha256: opt_str(exe_s, "seal_manifest_sha256"),
            tape_head_seq: exe_s.get("tape_head_seq").and_then(Value::as_u64),
            tape_head_sha256: opt_str(exe_s, "tape_head_sha256"),
            runner_path: opt_str(exe_s, "runner_path"),
            runner_sha256: opt_str(exe_s, "runner_sha256"),
        };
        let gate_s = sub("gate")?;
        let alphas = gate_s
            .get("alphas")
            .and_then(Value::as_arr)
            .map(|a| {
                a.iter()
                    .filter_map(|p| {
                        let kv = p.as_arr()?;
                        Some((
                            kv.first()?.as_str()?.to_string(),
                            kv.get(1)?.as_str()?.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let gate = GateLeg {
            source_path: opt_str(gate_s, "source_path"),
            source_sha256: opt_str(gate_s, "source_sha256"),
            verdict: req_str(gate_s, "verdict")?,
            reason: opt_str(gate_s, "reason"),
            alphas,
            passed: str_list(gate_s, "passed"),
            failed: str_list(gate_s, "failed"),
        };
        Ok(VerdictBinding {
            label: opt_str(v, "label"),
            bound_at: req_str(v, "bound_at")?,
            bound_at_ns: req_i64(v, "bound_at_ns")?,
            binder_version: req_str(v, "binder_version")?,
            claim,
            window,
            witness,
            executor,
            gate,
        })
    }

    /// Write the binding pretty-JSON (house style, trailing newline).
    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        std::fs::write(path, self.to_value().pretty())
            .map_err(|e| format!("{}: {}", path.display(), e))
    }

    /// Load and parse a stored binding.
    pub fn load(path: &std::path::Path) -> Result<VerdictBinding, String> {
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        let v = Value::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        VerdictBinding::from_value(&v)
    }
}

pub fn req_str(v: &Value, k: &str) -> Result<String, String> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("missing string field {k}"))
}

fn req_i64(v: &Value, k: &str) -> Result<i64, String> {
    v.get(k)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("missing integer field {k}"))
}

fn req_u64(v: &Value, k: &str) -> Result<u64, String> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing integer field {k}"))
}

fn opt_str(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

fn str_list(v: &Value, k: &str) -> Vec<String> {
    v.get(k)
        .and_then(Value::as_arr)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn fixture_binding() -> VerdictBinding {
        VerdictBinding {
            label: "synthetic".into(),
            bound_at: "2026-12-31T21:30:00.000000000Z".into(),
            bound_at_ns: 1_798_752_600_000_000_000,
            binder_version: crate::VERSION.into(),
            claim: ClaimLeg {
                mode: "doc".into(),
                doc_path: "/tmp/claim.md".into(),
                doc_sha256: "aa".repeat(32),
                commit_ts: "2026-12-31T20:00:00.000000000Z".into(),
                commit_ts_ns: 1_798_747_200_000_000_000,
                statement: "x beats y".into(),
                ledger: String::new(),
                seq: None,
                record_sha256: String::new(),
            },
            window: WindowLeg {
                manifest_path: "/tmp/seal.json".into(),
                manifest_sha256: "bb".repeat(32),
                content_digest: "cc".repeat(32),
                root: "/tmp/win".into(),
                sealed_at: "2026-12-31T21:00:00.000000000Z".into(),
                sealed_at_ns: 1_798_750_800_000_000_000,
                window_open: "2026-12-31T20:53:00.000000000Z".into(),
                window_open_ns: 1_798_750_380_000_000_000,
                file_count: 3,
                total_bytes: 90,
            },
            witness: WitnessLeg {
                tape_path: "/tmp/tape.jsonl".into(),
                records: 65,
                head_seq: 64,
                head_sha256: "dd".repeat(32),
                head_ts_ns: 1_798_750_800_000_000_100,
            },
            executor: ExecutorLeg {
                receipt_path: "/tmp/receipt.json".into(),
                receipt_sha256: "ee".repeat(32),
                exit: 0,
                timeout_flag: Some(false),
                in_sha256: "11".repeat(32),
                prompt_sha256: "22".repeat(32),
                seal_manifest_sha256: "bb".repeat(32),
                tape_head_seq: Some(64),
                tape_head_sha256: "dd".repeat(32),
                runner_path: String::new(),
                runner_sha256: String::new(),
            },
            gate: GateLeg {
                source_path: "/tmp/gate.txt".into(),
                source_sha256: "ff".repeat(32),
                verdict: "VERIFIED".into(),
                reason: "gated clean".into(),
                alphas: vec![("seal-match".into(), "2^-32".into())],
                passed: vec!["currency".into()],
                failed: vec![],
            },
        }
    }

    #[test]
    fn roundtrip() {
        let b = fixture_binding();
        let v = b.to_value();
        let text = v.pretty();
        let back = VerdictBinding::from_value(&Value::parse(&text).unwrap()).unwrap();
        assert_eq!(b, back);
    }

    #[test]
    fn rejects_foreign_schema_and_missing_legs() {
        let mut v = fixture_binding().to_value();
        if let Value::Obj(m) = &mut v {
            m[0] = ("schema".into(), Value::Str("other/v1".into()));
        }
        assert!(VerdictBinding::from_value(&v).is_err());
        let mut v2 = fixture_binding().to_value();
        if let Value::Obj(m) = &mut v2 {
            m.retain(|(k, _)| k != "witness");
        }
        assert!(VerdictBinding::from_value(&v2).is_err());
    }
}
