# GOAL — Switch CLI Zero-UX-Impact Security Hardening

## Goal
- Goal ID: 20270101-switch-zero-ux-security
- Outcome: Patch all verified zero-UX-impact security vulnerabilities and hardening gaps in `rusty-conduit-switch` (F-03, F-23, F-06, F-28, F-30) with regression tests and updated DOX contracts.
- Done when: All 4 phases pass their checks, `DOX.md` matches the updated behavior, and the full CI verification suite (`cargo fmt --check`, `clippy`, `test`, `rustdoc`, and `check-pure-rust-crypto.py`) exits 0.
- Goal status: awaiting-acceptance
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0004

## Execution
- Execution mode: delegated
- Planner tier: Antigravity (Gemini Neon High)
- Executor tier: herdr-subagent claude (opus, effort=high)
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked && python3 scripts/check-pure-rust-crypto.py

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20270101-switch-zero-ux-security
- Baseline commit: 94814ee1585f5bacda780bc2edf96a0f39e38e21
- Starting upstream at start: origin/main@94814ee1585f5bacda780bc2edf96a0f39e38e21
- Work upstream at start: none

## Phases
- [done] phase-0001 — Harden import-airswitch file permissions, atomic --force, and bounded .bak reads (F-03, F-28)
- [done] phase-0002 — Fail closed on bad hot-reload blocklists, bound watcher channel/debounce, and warn on tls_insecure_skip_verify (F-23, F-06, F-30)
- [done] phase-0003 — Bound TOML config, passphrase, and password_file reads with zeroization (F-28, F-30)
- [done] phase-0004 — Update DOX contracts and run full verification

## Handoff
- Current position: Gate D review passed; awaiting user acceptance
- Next role: planner
- Next action: present Gate D report to user for acceptance and optional squash choice
- Last verified evidence: Gate D full verification exited 0 (`cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked` 96 unit + 84 integration, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked`, `check-pure-rust-crypto.py` PURE_RUST_CRYPTO_OK); full diff `94814ee1585f5bacda780bc2edf96a0f39e38e21..HEAD` reviewed cleanly
- Blockers: none

## Review
- Reviewed by: Antigravity (Gemini Neon High)
- Verification result: PASS — `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked` (96 unit + 84 integration, 0 failed), `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked`, and `python3 scripts/check-pure-rust-crypto.py` (`PURE_RUST_CRYPTO_OK`) all exited 0
- Diff reviewed: `94814ee1585f5bacda780bc2edf96a0f39e38e21..HEAD` read in full (15 files changed, 0 scope drift)
- Findings: none blocking (note: pre-existing `FileConfig::from_toml_str` quotes offending lines on TOML syntax errors, documented in `DOX.md`; user-facing `docs/USER-GUIDE-ADVANCED.md` deferred to release docs pass)

## Log
- created ledger with 4 phases
- user approved Gates A-C; created isolated branch goal/20270101-switch-zero-ux-security from main@94814ee1585f5bacda780bc2edf96a0f39e38e21
- began execution; delegated phase-0001 to herdr-subagent claude (opus, effort=high)
- phase-0001 done: bounded .bak reads, 0o600 output, atomic --force replace
- planner accepted phase-0001 and delegated phase-0002 to herdr-subagent claude (opus, effort=high)
- phase-0002 done: hot-reload rejects unusable blocklist files, watcher channel and debounce bounded, `tls_insecure_skip_verify` warnings
- planner accepted phase-0002 and delegated phase-0003 to herdr-subagent claude (opus, effort=high)
- phase-0003 done: config file (4 MiB), MITM passphrase file and profile password files (64 KiB) must be bounded regular files, read into wiped buffers
- planner accepted phase-0003 and delegated phase-0004 to herdr-subagent claude (opus, effort=high)
- phase-0004 done: `DOX.md` and `tests/DOX.md` match phases 1-3; full verification suite passed
- Gate D review passed: full verification green, full diff reviewed with 0 scope drift; set status to awaiting-acceptance
