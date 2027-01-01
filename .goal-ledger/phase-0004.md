# phase-0004 — Update DOX contracts and run full verification

- Status: done
- Owner: executor
- Depends on: phase-0001, phase-0002, phase-0003
- Goal: Refresh `DOX.md` to reflect phases 1–3 accurately and run the full `rusty-conduit-switch` CI verification suite.
- Done when: `DOX.md` reflects the hardened `import-airswitch` permissions/atomic `--force`/bounds, fail-closed blocklist hot-reload, bounded watcher/debounce, `tls_insecure_skip_verify` warnings, and bounded config/secret file reads, and every command in `## Verify` exits 0.
- Pattern to follow: `DOX.md` Feature Map entries (`Configuration loading & validation`, `Atomic hot-reload`, `AirSwitch / ZeroOmega / SwitchyOmega import`, `Subscribed blocklists`).

## Context
- `DOX.md` requires a closeout doc pass whenever contracts, constraints, or feature behavior change.
- Do NOT modify `.rs` files, `Cargo.toml`, or `.github/` here; do NOT bump versions or tag a release.

## Scope
- In: `DOX.md`, `tests/DOX.md`
- Out: `src/`, `tests/`, `Cargo.toml`, `Cargo.lock`, `.github/`

## Sub-tasks
1. [done] Review `git diff` from phases 1–3 against `DOX.md` and `tests/DOX.md`, and update affected Project Rules / Feature Map bullets (including bounded config/secret/`.bak` reads, `0o600` atomic import output, fail-closed blocklist hot-reload, bounded watcher/debounce, and `upstream_tls_warnings`) so no doc contradicts the hardened behavior — done when: every changed behavior from phases 1–3 is accurately reflected in `DOX.md` and `tests/DOX.md`.
2. [done] Run the full `DOX.md` verification suite from the project root and record exact results in `## Evidence` — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- Any command in `## Verify` fails due to a code regression from phases 1–3 → stop, set Status: needs-human — reason: paste the failing command and error output (do NOT edit `.rs` files).

## Log
- (append-only, one line per event)
- sub-task 1: compared `git diff 94814ee HEAD` with both docs; updated 1 and added 2 Project Rules and updated 4 Feature Map entries in `DOX.md` and 2 Feature Map entries in `tests/DOX.md`; the old "a bad file is only logged" blocklist text now applies to startup only
- sub-task 2: ran every command in `## Verify` from the project root, first try; no fix-ups needed
- finding for the planner (not fixed, `.rs` is out of scope, predates this goal): a TOML syntax error prints the offending line, so an inline `password` on it reaches stderr and the log (`src/config.rs:548`, `from_toml_str`); `DOX.md` states this
- note for the planner: `docs/` is outside `Scope: In`, so the user guides do not describe the new behavior yet (`docs/USER-GUIDE-ADVANCED.md` sections on blocklist problems, hot-reload, and import)

## Evidence
- (append-only: command → observed result)
- `git diff --stat -- DOX.md tests/DOX.md` → 2 files changed, 9 insertions, 7 deletions; `git diff --check` → clean
- engine at the locked v0.9.0 (338b310): `src/routing.rs:453` and `src/mitm/mod.rs:126` still use `fs::read_to_string` → the "engine reads are unbounded at the pinned version" rule is accurate
- `cargo fmt --check` → exit 0
- `cargo clippy --all-targets --locked -- -D warnings` → exit 0
- `cargo test --locked` → exit 0; 96 unit + 84 integration tests passed, 0 failed
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked` → exit 0
- `python3 scripts/check-pure-rust-crypto.py` → `PURE_RUST_CRYPTO_OK`, exit 0
- `rusty-conduit-switch validate --config bad.toml` with `password = "canary-secret" x` → exit 1; the parse error quotes the whole line, including `canary-secret`
