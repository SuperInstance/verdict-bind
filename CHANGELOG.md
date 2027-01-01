# Changelog

## 0.1.0 — initial release

- `verdict-bind/v1` binding document: five legs (claim/window/witness/
  executor/gate), hand-rolled JSON (no serde), schema-first house style.
- `bind`: assemble from artifact paths with live re-verification of every
  leg + cross-leg identity (receipt cites bound seal manifest and tape head;
  in/prompt digests match sealed entries; tape head >= sealed_at).
- Ordering law: claim commit must precede window open —
  `P2-VOID-POST-HOC` rejection, exit 20 (first-class).
- AND-gate: VERIFIED + dirty executor exit (or timeout_flag) fails the gate
  leg; UNVERIFIED-until-gated posture records but never exits 0.
- `verify` (+`--deep` shell-out to eval-seal/write-witness with honest
  degrade), `list` over the hash-chained bindings journal
  (fleet-cell-envelope compatible; dual-verified).
- In-crate sha256 (house lineage) with standard KATs; content_digest and
  tape-canonical parity KATs against the real r3-pilot artifacts.
- Exit codes 0/10/20/30/2; zero deps, std only, forbid(unsafe_code),
  MSRV 1.74 (verified on 1.74 toolchain).
