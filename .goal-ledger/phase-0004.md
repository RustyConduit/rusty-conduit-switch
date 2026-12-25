# phase-0004 — Notice when a reload changes what `allow` means

- Status: done
- Owner: planner
- Depends on: phase-0002
- Goal: A reload that turns an allowlist into exceptions says so in the log.
- Done when: every command in Verify exits 0
- Pattern to follow: `src/reload.rs` `reload_once`, the `config reload: changes to non-reloadable fields` message

## Context
The user approved "`--allow` next to a list holds exceptions" together with a visible notice. Startup and `validate` print it, but a reload that adds `block_lists` to a config with only `allow` did not.

## Scope
- In: `src/reload.rs`
- Out: everything else

## Sub-tasks
1. [done] Log every notice of the new configuration that the old one did not have — done when: a unit test shows the notice after such a reload, and not again after the next one
2. [done] Run Verify — done when: every command exits 0

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- a notice appears that has nothing to do with the reload → stop, set Status: needs-human — reason: the notice

## Log
- created and started by the planner after the phase-0002 report pointed out the gap

## Evidence
- (append-only: command → observed result)
- Verify → every command exits 0; 155 tests passed, 0 failed
