//! `eval-seal-manifest/v1` reader + parity re-derivation.
//!
//! verdict-bind does NOT seal: sealing and drift attribution belong to
//! eval-seal. What lives here is the *reader* side of the manifest format,
//! pinned by KAT against eval-seal's live output on the real r3-pilot tree:
//!
//! - `content_digest()` reproduces eval-seal's environment-stable content
//!   digest byte-for-byte (its `manifest.rs::content_digest` projection:
//!   schema, file_count, total_bytes, per-entry {path,kind,bytes,sha256}
//!   with control-char separators).
//! - `rehash_tree()` streams sha256 over every manifest file entry and
//!   reports per-entry drift — the currency re-check every leg check needs.

use crate::json::Value;
use crate::rfc3339;
use crate::sha256::file_sha256;
use std::path::{Path, PathBuf};

/// The manifest schema tag eval-seal emits.
pub const MANIFEST_SCHEMA: &str = "eval-seal-manifest/v1";

/// One manifest entry (file | dir | symlink).
#[derive(Clone, Debug)]
pub struct Entry {
    pub path: String,
    pub kind: String,
    pub bytes: u64,
    pub mtime_ns: i64,
    pub sha256: String,
    pub target: String,
}

/// A parsed eval-seal manifest.
#[derive(Clone, Debug)]
pub struct Manifest {
    pub schema: String,
    pub sealed_at: String,
    pub root: String,
    pub file_count: u64,
    pub total_bytes: u64,
    pub excludes: Vec<String>,
    pub entries: Vec<Entry>,
}

/// Per-entry drift finding from a live re-hash.
#[derive(Clone, Debug, PartialEq)]
pub enum Drift {
    /// Manifest path no longer on disk.
    Missing(String),
    /// Live bytes differ from the sealed digest.
    ContentChanged(String),
}

impl Manifest {
    /// Parse `eval-seal-manifest/v1` from JSON text.
    pub fn parse(text: &str) -> Result<Manifest, String> {
        let v = Value::parse(text).map_err(|e| format!("manifest JSON: {e}"))?;
        let schema = v
            .get("schema")
            .and_then(Value::as_str)
            .ok_or("manifest missing schema")?
            .to_string();
        if schema != MANIFEST_SCHEMA {
            return Err(format!("not a {MANIFEST_SCHEMA}: got {schema}"));
        }
        let sealed_at = v
            .get("sealed_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let root = v
            .get("root")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let file_count = v
            .get("file_count")
            .and_then(Value::as_u64)
            .ok_or("missing file_count")?;
        let total_bytes = v
            .get("total_bytes")
            .and_then(Value::as_u64)
            .ok_or("missing total_bytes")?;
        let excludes = v
            .get("excludes")
            .and_then(Value::as_arr)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let mut entries = Vec::new();
        for e in v
            .get("entries")
            .and_then(Value::as_arr)
            .ok_or("missing entries array")?
        {
            let path = e
                .get("path")
                .and_then(Value::as_str)
                .ok_or("entry missing path")?
                .to_string();
            let kind = e
                .get("kind")
                .and_then(Value::as_str)
                .ok_or("entry missing kind")?
                .to_string();
            let mtime_ns = e
                .get("mtime_ns")
                .and_then(Value::as_i64)
                .ok_or_else(|| format!("entry {path} missing mtime_ns"))?;
            entries.push(Entry {
                path,
                kind,
                bytes: e.get("bytes").and_then(Value::as_u64).unwrap_or(0),
                mtime_ns,
                sha256: e
                    .get("sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                target: e
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            });
        }
        Ok(Manifest {
            schema,
            sealed_at,
            root,
            file_count,
            total_bytes,
            excludes,
            entries,
        })
    }

    /// Load a manifest from disk.
    pub fn load(path: &Path) -> Result<Manifest, String> {
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        Manifest::parse(&text)
    }

    /// Content digest: sha256 over the canonical, ENVIRONMENT-STABLE
    /// projection — eval-seal parity (`manifest.rs::content_digest`):
    /// schema, file_count, total_bytes and per-entry {path,kind,bytes,
    /// sha256,target} with `sealed_at`/`root`/mtime/mode removed. Pinned by
    /// KAT against the real batch-004 digest c89a681d...
    pub fn content_digest(&self) -> String {
        let mut parts = Vec::with_capacity(self.entries.len());
        for e in &self.entries {
            let mut s = format!("{}\u{1}{}", e.path, e.kind);
            if e.kind == "file" {
                s.push_str(&format!(
                    "\u{1}\u{2}{}\u{3}{}",
                    e.bytes,
                    crate::sha256::sha256_hex(e.sha256.as_bytes())
                ));
            } else if e.kind == "symlink" {
                s.push_str(&format!("\u{1}t:{}", e.target));
            }
            parts.push(s);
        }
        let joined = format!(
            "{}\u{0}{}\u{0}{}\u{0}{}",
            self.schema,
            self.file_count,
            self.total_bytes,
            parts.join("\u{0}")
        );
        crate::sha256::sha256_hex(joined.as_bytes())
    }

    /// Serialize back to the on-disk `eval-seal-manifest/v1` shape (used by
    /// test fixtures and golden files; byte-compatible with eval-seal's
    /// emission order).
    pub fn to_value(&self) -> Value {
        let entries = Value::Arr(
            self.entries
                .iter()
                .map(|e| {
                    let mut pairs = vec![
                        ("path", Value::Str(e.path.clone())),
                        ("kind", Value::Str(e.kind.clone())),
                        ("bytes", Value::num_u(e.bytes)),
                        ("mtime_ns", Value::num_i(e.mtime_ns)),
                        ("mode", Value::Str("0o664".into())),
                        ("sha256", Value::Str(e.sha256.clone())),
                    ];
                    if e.kind == "symlink" {
                        pairs.push(("target", Value::Str(e.target.clone())));
                    }
                    Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
                })
                .collect(),
        );
        Value::obj(vec![
            ("schema", Value::Str(self.schema.clone())),
            ("sealed_at", Value::Str(self.sealed_at.clone())),
            ("root", Value::Str(self.root.clone())),
            ("file_count", Value::num_u(self.file_count)),
            ("total_bytes", Value::num_u(self.total_bytes)),
            (
                "excludes",
                Value::Arr(self.excludes.iter().cloned().map(Value::Str).collect()),
            ),
            ("entries", entries),
        ])
    }

    /// Write the manifest pretty-JSON (trailing newline, house style).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(p) = path.parent() {
            if !p.as_os_str().is_empty() {
                std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
        }
        std::fs::write(path, self.to_value().pretty())
            .map_err(|e| format!("{}: {}", path.display(), e))
    }

    /// Window open = earliest witnessed byte activity inside the sealed
    /// tree: the minimum file-entry mtime_ns. Falls back to sealed_at_ns
    /// for empty trees (a window that opens as it closes).
    pub fn window_open_ns(&self) -> i64 {
        self.entries
            .iter()
            .filter(|e| e.kind == "file")
            .map(|e| e.mtime_ns)
            .min()
            .unwrap_or_else(|| rfc3339::parse_utc_ns(&self.sealed_at).unwrap_or(0))
    }

    /// sealed_at as integer unix-ns.
    pub fn sealed_at_ns(&self) -> Result<i64, String> {
        rfc3339::parse_utc_ns(&self.sealed_at)
    }

    /// Re-hash every file entry against live bytes under `root`.
    pub fn rehash_tree(&self) -> Vec<Drift> {
        let root = PathBuf::from(&self.root);
        let mut out = Vec::new();
        for e in &self.entries {
            if e.kind != "file" {
                continue;
            }
            let p = root.join(&e.path);
            match file_sha256(&p) {
                Ok(d) if d == e.sha256 => {}
                Ok(_) => out.push(Drift::ContentChanged(e.path.clone())),
                Err(_) => out.push(Drift::Missing(e.path.clone())),
            }
        }
        out
    }

    /// Manifest entry digest for a path suffix (cross-leg checks: the
    /// executor receipt names the input/prompt files it consumed).
    pub fn entry_sha_by_suffix(&self, suffix: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.kind == "file" && e.path.ends_with(suffix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn content_digest_matches_hand_computed() {
        // Hand-built two-file manifest; digest recomputed independently
        // with the projection spec — guards against separator/order typos.
        let m = Manifest {
            schema: MANIFEST_SCHEMA.into(),
            sealed_at: "2026-01-01T00:00:00.000000000Z".into(),
            root: "/tmp/x".into(),
            file_count: 2,
            total_bytes: 6,
            excludes: vec![],
            entries: vec![
                Entry {
                    path: "a".into(),
                    kind: "file".into(),
                    bytes: 3,
                    mtime_ns: 1,
                    sha256: crate::sha256::sha256_hex(b"aaa"),
                    target: String::new(),
                },
                Entry {
                    path: "b".into(),
                    kind: "file".into(),
                    bytes: 3,
                    mtime_ns: 2,
                    sha256: crate::sha256::sha256_hex(b"bbb"),
                    target: String::new(),
                },
            ],
        };
        let h = |d: &[u8]| crate::sha256::sha256_hex(d);
        let joined = format!(
            "{MANIFEST_SCHEMA}\u{0}2\u{0}6\u{0}{}\u{0}{}",
            format_args!("a\u{1}file\u{1}\u{2}3\u{3}{}", h(h(b"aaa").as_bytes())),
            format_args!("b\u{1}file\u{1}\u{2}3\u{3}{}", h(h(b"bbb").as_bytes())),
        );
        assert_eq!(m.content_digest(), h(joined.as_bytes()));
    }
    #[test]
    fn rejects_foreign_schema() {
        assert!(Manifest::parse(
            r#"{"schema":"other/v1","file_count":0,"total_bytes":0,"entries":[]}"#
        )
        .is_err());
    }
    #[test]
    fn window_open_is_min_mtime() {
        let mut m = Manifest {
            schema: MANIFEST_SCHEMA.into(),
            sealed_at: "2026-01-01T00:00:10.000000000Z".into(),
            root: "/tmp/x".into(),
            file_count: 2,
            total_bytes: 0,
            excludes: vec![],
            entries: vec![
                Entry {
                    path: "a".into(),
                    kind: "file".into(),
                    bytes: 0,
                    mtime_ns: 55,
                    sha256: String::new(),
                    target: String::new(),
                },
                Entry {
                    path: "b".into(),
                    kind: "file".into(),
                    bytes: 0,
                    mtime_ns: 42,
                    sha256: String::new(),
                    target: String::new(),
                },
            ],
        };
        assert_eq!(m.window_open_ns(), 42);
        m.entries.clear();
        m.file_count = 0;
        assert!(m.window_open_ns() > 0);
    }
}
