//! `verdict-bind` — the knot: binds a verdict to its evidence chain, zero deps.
//!
//! Four instruments already speak on the fleet box:
//!
//! - **prereg** — *before*: the claim was committed before the data existed.
//! - **eval-seal** — *window*: the scored tree was frozen at attempt-end.
//! - **write-witness** — *stream*: who wrote what, witnessed, hash-chained.
//! - **verdict-bind** (this crate) — *the knot*: pins claim, window, stream
//!   head, executor receipt, and gate verdict into one JSON document and
//!   re-verifies every leg against live artifacts, so no experiment
//!   hand-rolls the bind again (P2's 197-line `verdict_evidence.py` is the
//!   existence proof and the anti-pattern).
//!
//! Design: verdict-bind COMPOSES the other instruments' artifacts by
//! digest/reference — it never depends on them as cargo deps, never
//! re-implements their sealing or watching logic, and re-derives only the
//! plain sha256 identities that their emitted artifacts already pin
//! (`content_digest` recomputation is KAT-pinned against live eval-seal
//! output; drift beyond that is their verifiers' job, optionally shelled out
//! with `verify --deep`).
//!
//! Zero dependencies, std only, `#![forbid(unsafe_code)]`. Fleet
//! conventions: `schema` first key, exit codes per the brief below,
//! `RESULT key=value` grep lines.

#![forbid(unsafe_code)]

pub mod binding;
pub mod journal;
pub mod json;
pub mod rfc3339;
pub mod seal;
pub mod sha256;
pub mod tape;
pub mod verify;

/// Crate version, mirrors Cargo.toml.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The binding schema tag (fleet-cell registry-entry candidate).
pub const SCHEMA: &str = "verdict-bind/v1";

/// Genesis prev_hash of every house chain.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// Exit codes (verdict-bind convention; scripts gate on these):
// 0 = binding intact AND gate verdict VERIFIED, 10 = a named leg failed
// (drift, chain break, contradicted verdict, ungated verdict), 20 = ordering
// law violated (claim committed at/after window open: P2-VOID-POST-HOC),
// 30 = a bound artifact is missing/unreadable, 2 = usage or internal error.
pub const EXIT_VERIFIED: u8 = 0;
pub const EXIT_LEG_FAILED: u8 = 10;
pub const EXIT_ORDERING: u8 = 20;
pub const EXIT_MISSING: u8 = 30;
pub const EXIT_USAGE: u8 = 2;
