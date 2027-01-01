//! The bindings journal: a hash-chained JSONL of bound verdicts. Every
//! line is a fleet-cell-compatible envelope record whose measurement IS
//! the `verdict-bind/v1` binding object — so `fleet-cell verify --tape`
//! and `verify_tape.py` walk it unchanged, and the journal can be
//! replayed onto the fleet-state tape with `fleet-cell ingest
//! --schema verdict-bind/v1`.

use crate::binding::VerdictBinding;
use crate::json::Value;
use crate::tape;
use std::path::Path;

/// Append a binding to the journal, chain-style (prev = sha256 of the
/// previous line's hash, exactly the house tape rule). Returns
/// (seq, record hash, line number).
pub fn append(journal_path: &Path, b: &VerdictBinding) -> Result<(u64, String), String> {
    let (rec, _lineno) = tape::append_record(journal_path, b.bound_at_ns, &b.to_value())?;
    let seq = rec
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or("internal: seq missing")?;
    let hash = rec
        .get("sha256")
        .and_then(Value::as_str)
        .ok_or("internal: hash missing")?
        .to_string();
    Ok((seq, hash))
}

/// One journal line summarized for `list`.
#[derive(Debug)]
pub struct EntryView {
    pub seq: u64,
    pub line: usize,
    pub label: String,
    pub bound_at: String,
    pub verdict: String,
    pub head: String,
    pub content_digest: String,
}

/// Walk the journal: chain-verify + parse every binding into a view.
/// Returns the views plus the chain report; a chain break or an
/// unparsable binding line fails the walk (the caller maps it to exit 10).
pub fn list(journal_path: &Path) -> Result<(Vec<EntryView>, tape::TapeReport), String> {
    let report = tape::verify_chain(journal_path)?;
    let text = tape::file_text(journal_path)?;
    let mut views = Vec::new();
    let mut line_no = 0usize;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        line_no += 1;
        let rec = Value::parse(t).map_err(|e| format!("journal line {line_no}: {e}"))?;
        let m = rec
            .get("measurement")
            .ok_or_else(|| format!("journal line {line_no}: no measurement"))?;
        let b =
            VerdictBinding::from_value(m).map_err(|e| format!("journal line {line_no}: {e}"))?;
        views.push(EntryView {
            seq: rec.get("seq").and_then(Value::as_u64).unwrap_or(0),
            line: line_no,
            label: b.label.clone(),
            bound_at: b.bound_at.clone(),
            verdict: b.gate.verdict.clone(),
            head: b.witness.head_sha256.clone(),
            content_digest: b.window.content_digest.clone(),
        });
    }
    Ok((views, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::tests::fixture_binding;

    #[test]
    fn append_list_chain() {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "verdict-bind-journal-{}-j1.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        let mut b = fixture_binding();
        for i in 0..3 {
            b.label = format!("b{i}");
            b.window.content_digest = format!("{:02}", i).repeat(32);
            append(&p, &b).unwrap();
        }
        let (views, rep) = list(&p).unwrap();
        assert!(rep.verified);
        assert_eq!(views.len(), 3);
        assert_eq!(views[2].label, "b2");
        assert_eq!(views[2].seq, 2);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn tampered_journal_names_the_line() {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "verdict-bind-journal-{}-j2.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        let b = fixture_binding();
        append(&p, &b).unwrap();
        append(&p, &b).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        lines[0] = lines[0].replace("synthetic", "synthetix");
        std::fs::write(&p, format!("{}\n", lines.join("\n"))).unwrap();
        // The payload edit is caught by the chain walk, at the exact line.
        let (views, rep) = list(&p).unwrap();
        assert_eq!(views.len(), 2);
        assert!(!rep.verified, "tampered line must fail the chain walk");
        assert_eq!(rep.errors[0].line, 1);
        assert_eq!(rep.errors[0].error, "record hash mismatch");
        let _ = std::fs::remove_file(&p);
    }
}
