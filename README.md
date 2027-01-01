# verdict-bind

**The knot.** Zero-dep Rust CLI that binds a verdict to its evidence chain —
preregistered claim ↔ sealed evaluation window ↔ witnessed stream ↔ executor
receipt ↔ gate result — so no experiment hand-rolls that binding again.

The modular-harmony inventory had three instruments and no knot:

| instrument | answers | question it owns |
|---|---|---|
| **prereg** | *before* | was the claim committed before the data existed? |
| **eval-seal** | *window* | did the scored tree stay frozen after attempt-end? |
| **write-witness** | *stream* | who wrote what, when, durably? |
| **verdict-bind** | **the knot** | do these five artifacts actually refer to the SAME attempt? |

Each instrument attests its own slice. Nothing until now made *"PASS"* mean
*"this claim, this window, this stream head, this receipt, gated clean — and
re-checkable next month."* P2 proved the gap: `verdict_evidence.py` (197
lines of Python) hand-rolls the bind **and** copies e-value math. This crate
extracts the bind and leaves the math in fleet-evidence.

## The P2 story, mechanized

P2-READY's law: **alphas pre-registered BEFORE the first instrumented tick,
executor-clean-exit AND-gated, workdir-currency gated, verdicts UNVERIFIED
until gated**. verdict-bind turns each clause into an exit code:

- **Ordering law** — the claim's commit timestamp must precede the window
  open (`min mtime_ns` across sealed entries). A verdict bound to a claim
  registered after the window is **REJECTED** with `ORDERING-VIOLATION
  P2-VOID-POST-HOC`, exit **20**, and no binding is written. This is the
  430-r2 / P2-VOID-POST-HOC discriminator as a first-class error.
- **AND-gate** — a binding whose executor receipt carries `exit != 0` or
  `timeout_flag` cannot hold a VERIFIED verdict: the gate leg fails (exit
  **10**). Exactly the shape 430-r2 shipped (check passed, exec −15, PASS
  relayed).
- **UNVERIFIED-until-gated** — bind before the final gate and the binding
  records `verdict=UNVERIFIED`; it is written and journalized (the posture
  is auditable) but never exits 0 until the gate artifact binds clean.
- **Currency** — every verify re-hashes the sealed tree; a single flipped
  byte names the `window` leg the way eval-seal named `triage_batch_039.md`.

## Use

```bash
# bind at the gate (r3-pilot batch 004 — the worked example):
verdict-bind bind --out b.json --journal bindings.jsonl \
    --seal  windows/004/seal.json \            # eval-seal manifest
    --tape  out/tapes/pilot.tape.jsonl \       # write-witness stream
    --receipt out/receipts/batch_004.json \    # executor receipt
    --claim-ledger prereg.p2.jsonl --claim-seq 0 \  # or --claim-doc D.md
    --gate out/receipts/batch_004.final-verify.txt \
    --alpha currency=2^-32 --passed executor_clean_exit

verdict-bind verify b.json          # re-check every leg, name any drift
verdict-bind verify b.json --deep   # + shell out to the real verifiers
verdict-bind list --journal bindings.jsonl
```

Exit codes (scripts gate on these): **0** all legs + VERIFIED · **10** a
named leg failed (drift, chain break, AND-gate contradiction, or a
non-VERIFIED verdict) · **20** ordering law violated · **30** bound artifact
missing · **2** usage.

## Design decision: compose by file + digest; shell out only for depth

verdict-bind **does not depend on** prereg / eval-seal / write-witness as
cargo deps (zero-dep family rule) and **does not re-implement their crypto**.
The core path reads their emitted artifacts and re-derives plain sha256
identities it can prove faithful:

- the `content_digest` projection is recomputed in-crate and KAT-pinned to
  eval-seal's live output on the real batch-004 manifest (`c89a681d…`);
- the tape/ledger/journal envelope chain matches the house
  `sha256(canonical_json({seq, ts, measurement, prev_hash}))` rule and
  verifies the real 65-record pilot tape head (`3a38f709…`) byte-exactly;
- `verify --deep` additionally runs the real `eval-seal verify` and
  `write-witness verify` binaries when discoverable
  (`VERDICT_BIND_EVAL_SEAL` / `VERDICT_BIND_WRITE_WITNESS` or PATH) and
  folds their verdicts into the named legs; absent binaries degrade to a
  printed `degraded to in-crate re-hash` note, never a silent pass.

Why not shell-out-only: a binding is evidence and evidence outlives tools —
a machine holding the artifacts but not the binaries must still be able to
re-check the knot. Why not re-implement their logic: straggler attribution,
watching, and gate math are their verifiers' jobs (QB4: "a binding is only
as strong as its legs" — the trust anchors stay theirs; this crate adds the
*cross-references* nobody owned: receipt→seal→tape-head→claim).

## The binding (`verdict-bind/v1`)

One pretty-JSON document; five legs, each pinned by digest:

```text
claim    mode=ledger|doc, doc sha, commit ts (+ ledger seq/record sha)
window   manifest sha, content_digest, root, sealed_at, window_open_ns
witness  tape path, records, head_seq, head_sha256, head_ts_ns
executor receipt sha, exit, timeout_flag, in/prompt shas, cited seal+head,
         optional runner pin
gate     source sha, VERIFIED|REFUTED|UNVERIFIED, reason, alphas (strings),
         passed/failed leg names
```

The journal (`list`) is a fleet-cell-compatible hash chain: every line
embeds the binding as `measurement`, prev-linked like the house tapes —
`fleet-cell verify --tape bindings.jsonl` passes (pinned KAT).

## Honest limits

- Composes other tools' artifacts; trust anchors are THEIR verifiers. A
  forged prereg ledger that chains internally will pass the claim leg —
  pin the ledger head onto the fleet-state tape to anchor it.
- `doc`-mode claim timestamps are binder-recorded file mtimes (mtimes are
  backdatable). `ledger`-mode claims are chain-witnessed — the strong
  posture; use it wherever prereg ran.
- Re-hash covers the manifest's recorded set; tree-level additions are
  eval-seal's verify job (run `--deep` for that axis).
- Gate semantics (alpha math, e-values, Ville) live in fleet-evidence / the
  runner. verdict-bind records and re-verifies gate OUTPUTS only.
- No witness tape watching, no sealing, no network, no unsafe.

## fleet-cell registry entry (0.3.0-scheme candidate)

Next fleet-cell bump should register schema `verdict-bind/v1`, kind
`verdict`, cell address `verdict.<label>` or `verdict.<content_digest12>`,
exact top-level key set:

```text
bound_at, bound_at_ns, binder_version, claim, executor, gate, label, schema, window, witness
```

Until then `fleet-cell ingest --schema verdict-bind/v1` ingests the binding
as a generic `artifact.<sha12>` cell with the expected `WARN schema_override`
line (0.3.0 sniff behavior); the journal's own envelope already verifies.

## Guarantees

- Zero dependencies, std only, `#![forbid(unsafe_code)]`, MSRV **1.74**
  (verified on an isolated 1.74 toolchain; siblings: eval-seal 1.75,
  box-state 1.74).
- 44 tests green, zero warnings, clippy `--all-targets -- -D warnings`
  clean: sha256 standard vectors (empty / "abc" / 1M-a / 56-byte boundary),
  content_digest parity on real seal, canonical-chain parity on the real
  witness tape, fleet-cell dual-verify of the journal, ordering-law exit-20
  discrimination (ledger + doc-mode fixtures), byte-flip → window leg,
  truncate → witness leg, hex-flip ledger → claim leg, journal tamper →
  list fails, missing artifacts → exit 30, AND-gate contradiction, receipt
  cross-leg failure, UNVERIFIED-until-gated posture, and a REAL-DATA
  end-to-end: r3-pilot batch 004 binds VERIFIED legs=5/5 and deep-verifies
  clean against the live production artifacts (read-only).

## License

MIT OR Apache-2.0.
