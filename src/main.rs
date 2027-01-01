//! verdict-bind CLI — `bind`, `verify`, `list`.
//!
//! Exit codes (this crate's convention, scripts gate on these):
//! 0 = every leg re-verified AND gate verdict VERIFIED;
//! 10 = a named leg failed (drift, chain break, AND-gate contradiction, or a
//!      binding that is intact but whose verdict is UNVERIFIED/REFUTED);
//! 20 = ordering law violated (claim not committed before window open);
//! 30 = a bound artifact is missing; 2 = usage/IO.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use verdict_bind::binding::{
    ClaimLeg, ExecutorLeg, GateLeg, VerdictBinding, WindowLeg, WitnessLeg,
};
use verdict_bind::json::Value;
use verdict_bind::seal::Manifest;
use verdict_bind::sha256::file_sha256;
use verdict_bind::tape;
use verdict_bind::verify::{self, DeepTools};
use verdict_bind::{rfc3339, EXIT_LEG_FAILED, EXIT_MISSING, EXIT_USAGE, SCHEMA, VERSION};

const USAGE: &str = "\
verdict-bind — bind a verdict to its evidence chain (zero-dep)

USAGE:
    verdict-bind bind --out BINDING.json [--journal J.jsonl] \\
        --seal M.json --tape T.jsonl --receipt R.json \\
        (--claim-ledger L.jsonl --claim-seq N [--claim-doc D] | --claim-doc D [--claim-ts RFC3339]) \\
        [--claim-statement S] [--runner PATH] [--label L] \\
        [--gate G [--verdict VERIFIED|REFUTED|UNVERIFIED] [--reason R] \\
         [--alpha k=v]... [--passed name]... [--failed name]...]
    verdict-bind verify BINDING.json [--deep]
    verdict-bind list --journal J.jsonl
    verdict-bind --version | --help

bind     assemble a verdict-bind/v1 binding from live artifacts, RE-VERIFY
         every leg (seal tree re-hash, tape chain + head, receipt identity,
         cross-leg seal/tape references, claim digest) and enforce the
         ordering law: claim committed BEFORE window open, else REJECT.
verify   re-check a stored binding against the artifacts; any drifted leg
         is named. --deep additionally shells out to eval-seal verify and
         write-witness verify when their binaries are discoverable
         (VERDICT_BIND_EVAL_SEAL / VERDICT_BIND_WRITE_WITNESS or PATH);
         absent binaries degrade to a named WARN, never a fake pass.
list     walk the bindings journal (fleet-cell-compatible hash chain) and
         print one line per bound verdict.

EXIT CODES: 0 verified (all legs + VERIFIED gate) / 10 leg failed (named) /
20 ordering violation (P2-VOID-POST-HOC) / 30 missing artifact / 2 usage.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("ERROR {msg}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(USAGE.into());
    };
    match cmd {
        "--version" | "-V" => {
            println!("verdict-bind {VERSION}");
            Ok(ExitCode::SUCCESS)
        }
        "--help" | "-h" => {
            print!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        "bind" => bind(&args[1..]),
        "verify" => verify_cmd(&args[1..]),
        "list" => list_cmd(&args[1..]),
        other => Err(format!("unknown command {other}\n{USAGE}")),
    }
}

/// Minimal flag parser: `--key value` pairs + repeatable `--key value`
/// collected into vectors + bare flags.
struct Args {
    pos: Vec<String>,
    flags: Vec<String>,
    vals: Vec<(String, String)>,
}

impl Args {
    fn parse(args: &[String]) -> Args {
        let mut a = Args {
            pos: Vec::new(),
            flags: Vec::new(),
            vals: Vec::new(),
        };
        let mut i = 0;
        while i < args.len() {
            let t = &args[i];
            if t.starts_with("--") && t.len() > 2 {
                if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    a.vals.push((t.clone(), args[i + 1].clone()));
                    i += 2;
                    continue;
                }
                a.flags.push(t.clone());
            } else {
                a.pos.push(t.clone());
            }
            i += 1;
        }
        a
    }
    fn val(&self, k: &str) -> Option<&str> {
        self.vals
            .iter()
            .find(|(kk, _)| kk == k)
            .map(|(_, v)| v.as_str())
    }
    fn vals(&self, k: &str) -> Vec<String> {
        self.vals
            .iter()
            .filter(|(kk, _)| kk == k)
            .map(|(_, v)| v.clone())
            .collect()
    }
    fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
    fn require(&self, k: &str) -> Result<String, String> {
        self.val(k)
            .map(str::to_string)
            .ok_or_else(|| format!("missing required {k}"))
    }
}

fn bind(args: &[String]) -> Result<ExitCode, String> {
    let a = Args::parse(args);
    let out = a.require("--out")?;
    let journal = a.val("--journal").map(str::to_string);
    let seal_path = a.require("--seal")?;
    let tape_path = a.require("--tape")?;
    let receipt_path = a.require("--receipt")?;

    // Refuse to fabricate: required inputs must exist before assembly.
    let mut missing: Vec<String> = Vec::new();
    for p in [&seal_path, &tape_path, &receipt_path] {
        if !Path::new(p).exists() {
            missing.push(p.clone());
        }
    }

    // --- window leg from the live manifest ---
    let manifest_text = if Path::new(&seal_path).exists() {
        std::fs::read_to_string(&seal_path).map_err(|e| format!("{seal_path}: {e}"))?
    } else {
        String::new()
    };
    let manifest = Manifest::parse(&manifest_text);
    let (wleg, manifest_ok) = match &manifest {
        Ok(m) => {
            let open = m.window_open_ns();
            (
                WindowLeg {
                    manifest_path: seal_path.clone(),
                    manifest_sha256: verdict_bind::verify::sha_text(&manifest_text),
                    content_digest: m.content_digest(),
                    root: m.root.clone(),
                    sealed_at: m.sealed_at.clone(),
                    sealed_at_ns: m.sealed_at_ns().unwrap_or(0),
                    window_open: rfc3339::format_utc_ns(open),
                    window_open_ns: open,
                    file_count: m.file_count,
                    total_bytes: m.total_bytes,
                },
                true,
            )
        }
        Err(_) => (
            WindowLeg {
                manifest_path: seal_path.clone(),
                manifest_sha256: String::new(),
                content_digest: String::new(),
                root: String::new(),
                sealed_at: String::new(),
                sealed_at_ns: 0,
                window_open: String::new(),
                window_open_ns: 0,
                file_count: 0,
                total_bytes: 0,
            },
            false,
        ),
    };

    // --- witness leg from the live tape ---
    let wrep = if Path::new(&tape_path).exists() {
        tape::verify_chain(Path::new(&tape_path)).ok()
    } else {
        None
    };
    let witness = match &wrep {
        Some(r) => WitnessLeg {
            tape_path: tape_path.clone(),
            records: r.records as u64,
            head_seq: r.head_seq.unwrap_or(0),
            head_sha256: r.head_hash.clone().unwrap_or_default(),
            head_ts_ns: r.head_ts_ns.unwrap_or(0),
        },
        None => WitnessLeg {
            tape_path: tape_path.clone(),
            records: 0,
            head_seq: 0,
            head_sha256: String::new(),
            head_ts_ns: 0,
        },
    };

    // --- executor leg from the live receipt ---
    let receipt_text = if Path::new(&receipt_path).exists() {
        std::fs::read_to_string(&receipt_path).ok()
    } else {
        None
    };
    let mut executor = match &receipt_text {
        Some(text) => {
            let rv = Value::parse(text).ok();
            let field = |k: &str| -> String {
                rv.as_ref()
                    .and_then(|v| v.get(k))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            ExecutorLeg {
                receipt_path: receipt_path.clone(),
                receipt_sha256: verdict_bind::verify::sha_text(text),
                exit: rv
                    .as_ref()
                    .and_then(|v| v.get("exit"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                timeout_flag: rv
                    .as_ref()
                    .and_then(|v| v.get("timeout_flag"))
                    .and_then(Value::as_bool),
                in_sha256: field("in_sha256"),
                prompt_sha256: field("prompt_sha256"),
                seal_manifest_sha256: field("seal_manifest_sha256"),
                tape_head_seq: rv
                    .as_ref()
                    .and_then(|v| v.get("tape_head_seq"))
                    .and_then(Value::as_u64),
                tape_head_sha256: field("tape_head_sha256"),
                runner_path: String::new(),
                runner_sha256: String::new(),
            }
        }
        None => ExecutorLeg {
            receipt_path: receipt_path.clone(),
            receipt_sha256: String::new(),
            exit: 0,
            timeout_flag: None,
            in_sha256: String::new(),
            prompt_sha256: String::new(),
            seal_manifest_sha256: String::new(),
            tape_head_seq: None,
            tape_head_sha256: String::new(),
            runner_path: String::new(),
            runner_sha256: String::new(),
        },
    };

    // --- claim leg: ledger record (chain-witnessed) or sha-pinned doc ---
    let mut claim = ClaimLeg {
        mode: "doc".into(),
        doc_path: String::new(),
        doc_sha256: String::new(),
        commit_ts: String::new(),
        commit_ts_ns: 0,
        statement: a.val("--claim-statement").unwrap_or("").to_string(),
        ledger: String::new(),
        seq: None,
        record_sha256: String::new(),
    };
    if let (Some(ledger), Some(seq)) = (a.val("--claim-ledger"), a.val("--claim-seq")) {
        let seq: u64 = seq.parse().map_err(|_| "--claim-seq must be an integer")?;
        claim.mode = "ledger".into();
        claim.ledger = ledger.to_string();
        claim.seq = Some(seq);
        if !Path::new(ledger).exists() {
            missing.push(ledger.to_string());
        } else {
            let rec = verify::ledger_record(Path::new(ledger), seq)?;
            claim.record_sha256 = rec
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            claim.commit_ts_ns = rec.get("ts").and_then(Value::as_i64).unwrap_or(0);
            claim.commit_ts = rfc3339::format_utc_ns(claim.commit_ts_ns);
            let m = rec.get("measurement");
            claim.doc_sha256 = m
                .and_then(|x| x.get("doc_sha256"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            claim.doc_path = a
                .val("--claim-doc")
                .or_else(|| m.and_then(|x| x.get("doc_path")).and_then(Value::as_str))
                .unwrap_or("")
                .to_string();
        }
    } else {
        let doc = a.require("--claim-doc")?;
        claim.doc_path = doc.clone();
        if !Path::new(&doc).exists() {
            missing.push(doc.clone());
        } else {
            claim.doc_sha256 = file_sha256(Path::new(&doc))?;
            let open = if manifest_ok { wleg.window_open_ns } else { 0 };
            let ns = match a.val("--claim-ts") {
                Some(ts) => rfc3339::parse_utc_ns(ts).map_err(|e| format!("--claim-ts: {e}"))?,
                None => file_mtime_ns(&doc).unwrap_or(open),
            };
            claim.commit_ts_ns = ns;
            claim.commit_ts = rfc3339::format_utc_ns(ns);
        }
    }
    if let Some(runner) = a.val("--runner") {
        executor.runner_path = runner.to_string();
        match file_sha256(Path::new(runner)) {
            Ok(s) => executor.runner_sha256 = s,
            Err(_) => missing.push(runner.to_string()),
        }
    }

    // --- gate leg ---
    let mut gate = GateLeg {
        source_path: String::new(),
        source_sha256: String::new(),
        verdict: "UNVERIFIED".into(),
        reason: "no gate artifact bound at bind time".into(),
        alphas: Vec::new(),
        passed: Vec::new(),
        failed: Vec::new(),
    };
    // Integrity posture: a VERIFIED/REFUTED verdict must stand on a bound
    // gate artifact; only UNVERIFIED (the pre-gate record) may be sourceless.
    if a.val("--verdict").is_some() && a.val("--gate").is_none() {
        return Err(
            "--verdict requires --gate (a VERIFIED/REFUTED verdict must cite its gate artifact)"
                .into(),
        );
    }
    for kv in a.vals("--alpha") {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| format!("--alpha wants k=v, got {kv}"))?;
        gate.alphas.push((k.to_string(), v.to_string()));
    }
    gate.passed = a.vals("--passed");
    gate.failed = a.vals("--failed");
    if let Some(g) = a.val("--gate") {
        gate.source_path = g.to_string();
        let gtext = match std::fs::read_to_string(g) {
            Ok(t) => t,
            Err(_) => {
                missing.push(g.to_string());
                String::new()
            }
        };
        gate.source_sha256 = gtext.pipe_sha();
        let drifted = gtext
            .lines()
            .any(|l| l.contains("schema=eval-seal-report") && l.contains("verdict=DRIFTED"));
        let current = gtext
            .lines()
            .any(|l| l.contains("schema=eval-seal-report") && l.contains("verdict=CURRENT"));
        gate.verdict = match a.val("--verdict") {
            Some(v) => v.to_string(),
            None => {
                if current && !drifted {
                    "VERIFIED".to_string()
                } else {
                    "UNVERIFIED".to_string()
                }
            }
        };
        gate.reason = a.val("--reason").map(str::to_string).unwrap_or_else(|| {
            format!("gate source {g} (eval-seal-report CURRENT={current} DRIFTED={drifted})")
        });
    }

    if !missing.is_empty() {
        for m in &missing {
            eprintln!("MISSING {m}");
        }
        println!(
            "RESULT schema={SCHEMA} verdict=- legs=- failed=- exit={}",
            EXIT_MISSING
        );
        return Ok(ExitCode::from(EXIT_MISSING));
    }
    if !manifest_ok {
        eprintln!("ERROR seal manifest unparsable: {seal_path}");
        return Ok(ExitCode::from(EXIT_LEG_FAILED));
    }

    let now = rfc3339::now_ns();
    let b = VerdictBinding {
        label: a.val("--label").unwrap_or("").to_string(),
        bound_at: rfc3339::format_utc_ns(now),
        bound_at_ns: now,
        binder_version: VERSION.to_string(),
        claim,
        window: wleg,
        witness,
        executor,
        gate,
    };

    let rep = verify::check(&b, None);
    print_report(&b.label, &rep);
    let code = rep.exit_code();
    // Write only when the binding itself is sound: leg integrity green and
    // no ordering violation. A sound-but-ungated binding (exit 10 naming
    // only gate-verdict) IS still recorded — that is the UNVERIFIED-until-
    // gated posture; scripts gate on the exit code.
    let sound =
        rep.missing.is_empty() && rep.ordering_violation.is_none() && rep.legs.iter().all(|l| l.ok);
    if sound {
        b.save(Path::new(&out))?;
        println!("WROTE {out}");
        if let Some(j) = &journal {
            let (seq, head) = verdict_bind::journal::append(Path::new(j), &b)?;
            println!("JOURNALED {j} seq={seq} head={head}");
        }
    } else {
        println!("NOT-BOUND (legs unsound — no binding written)");
    }
    Ok(ExitCode::from(code))
}

fn verify_cmd(args: &[String]) -> Result<ExitCode, String> {
    let a = Args::parse(args);
    let path = a
        .pos
        .first()
        .cloned()
        .ok_or_else(|| "verify needs BINDING.json".to_string())?;
    let b = VerdictBinding::load(Path::new(&path)).map_err(|e| format!("{path}: {e}"))?;
    let deep = if a.flag("--deep") {
        Some(DeepTools::discover())
    } else {
        None
    };
    let rep = verify::check(&b, deep.as_ref());
    print_report(&b.label, &rep);
    Ok(ExitCode::from(rep.exit_code()))
}

fn list_cmd(args: &[String]) -> Result<ExitCode, String> {
    let a = Args::parse(args);
    let journal = a.require("--journal")?;
    let jp = PathBuf::from(&journal);
    if !jp.exists() {
        eprintln!("MISSING {journal}");
        return Ok(ExitCode::from(EXIT_MISSING));
    }
    let (views, rep) = verdict_bind::journal::list(&jp).map_err(|e| e.to_string())?;
    for v in &views {
        println!(
            "BIND seq={} bound_at={} label={} verdict={} content_digest={} head={}",
            v.seq,
            v.bound_at,
            v.label,
            v.verdict,
            short(&v.content_digest),
            short(&v.head)
        );
    }
    let code = if rep.verified {
        println!(
            "RESULT schema=verdict-bind/journal records={} verified=true exit=0",
            rep.records
        );
        ExitCode::SUCCESS
    } else {
        let first = rep
            .errors
            .first()
            .map(|e| format!("line {}: {}", e.line, e.error))
            .unwrap_or_default();
        println!("RESULT schema=verdict-bind/journal records={} verified=false failed=journal({first}) exit={EXIT_LEG_FAILED}", rep.records);
        ExitCode::from(EXIT_LEG_FAILED)
    };
    Ok(code)
}

fn print_report(label: &str, rep: &verify::Report) {
    for m in &rep.missing {
        eprintln!("MISSING {m}");
    }
    if let Some(o) = &rep.ordering_violation {
        eprintln!("ORDERING-VIOLATION {o}");
    }
    for l in &rep.legs {
        if l.ok {
            println!("LEG {} ok", l.name);
        } else {
            println!("LEG {} FAIL", l.name);
        }
        for d in &l.details {
            println!("  {d}");
        }
    }
    let failed = rep.failed_legs();
    println!(
        "RESULT schema={SCHEMA} label={label} verdict={} legs={}/{} failed={} exit={}",
        rep.verdict,
        rep.legs_passed(),
        rep.legs.len(),
        if failed.is_empty() {
            "-".to_string()
        } else {
            failed.join(",")
        },
        rep.exit_code()
    );
}

fn short(h: &str) -> String {
    h.chars().take(12).collect()
}

fn file_mtime_ns(path: &str) -> Option<i64> {
    let md = std::fs::metadata(path).ok()?;
    let t = md.modified().ok()?;
    let d = t.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(d.as_nanos() as i64)
}

/// Tiny helper: sha256 hex of a &str, method-style for readable assembly.
trait PipeSha {
    fn pipe_sha(&self) -> String;
}
impl PipeSha for String {
    fn pipe_sha(&self) -> String {
        verdict_bind::verify::sha_text(self)
    }
}
