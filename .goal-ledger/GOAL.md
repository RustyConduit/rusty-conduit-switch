# GOAL — Blocklist files in rusty-conduit-switch

## Goal
- Goal ID: 20261225-blocklist-files
- Outcome: `rusty-conduit-switch --block-list <file>` (or TOML `block_lists`) blocks the hosts on downloaded blocklists before any routing rule, follows changed files and a changed `block_lists` setting without a restart, and is documented.
- Done when: Full verification exits 0; and the real binary, started with a downloaded HaGeZi list, answers 403 for a listed host and its subdomain and passes an exception and an unlisted host; and a `block_lists` change in `config.toml` applies on hot reload
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0003

## Execution
- Execution mode: delegated
- Planner tier: Claude Opus 5.6 (Claude Code, primary session)
- Executor tier: claude --model opus --effort medium via the herdr-subagent skill
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && python3 scripts/check-pure-rust-crypto.py

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261225-blocklist-files
- Baseline commit: aa9e593a95c3dd3210c9fd2222b0ab8ae21dd87e
- Starting upstream at start: origin/main@aa9e593a95c3dd3210c9fd2222b0ab8ae21dd87e
- Work upstream at start: none

## Phases
- [done] phase-0001 — Read and enforce blocklist files
- [done] phase-0002 — Hot reload of the setting
- [done] phase-0003 — User guides, Docker guide and DOX
- [done] phase-0004 — Notice when a reload changes what `allow` means

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Full verification exits 0 (155 tests); the real binary with HaGeZi Pro (240,864 names), added to block_lists while running, answers 403 for a listed host and its subdomain over HTTP and CONNECT, refuses it over SOCKS, passes an exception and an unlisted host; SIGHUP picks up a replaced file at once and removing the setting lifts the block
- Blockers: none

## Review
- Reviewed by: planner (Claude Opus 5.6)
- Verification result: Full verification exits 0 (155 tests); the real binary with HaGeZi Pro (240,864 names), added to block_lists while running, answers 403 for a listed host and its subdomain over HTTP and CONNECT, refuses it over SOCKS, passes an exception and an unlisted host; SIGHUP picks up a replaced file at once and removing the setting lifts the block
- Diff reviewed: aa9e593..fd44aeb, read phase by phase in full
- Findings: a reload did not log the allow NOTICE; fixed in phase-0004

## Log
- created ledger with 3 phases
- approved by the user, with one session per repository at the same time, `--allow` next to a list as exceptions with a notice, and one squashed commit on acceptance
- delegated phase-0001
- phase-0001 done: blocklist files read and enforced; Verify passed
- planner: reviewed phase-0001 (diff read in full, Verify rerun: all pass); delegated phase-0002
- phase-0002 done: a reload keeps, re-reads and replaces the blocklist files; Verify passed
- planner: reviewed phase-0002 (diff read in full, Verify rerun: all pass); added phase-0004 for the missing notice on reload
- phase-0004 done
- planner: phase-0004 done; delegated phase-0003
- phase-0003 done: guides, README and DOX describe blocklists; Verify passed
- planner: Gate D passed
- user accepted the goal on 2026-12-25 and chose one squashed commit; goal completed
