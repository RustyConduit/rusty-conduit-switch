# phase-0002 — Hot reload of the setting

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: A reload keeps the lists, applies a changed `block_lists`, and re-reads changed files at once.
- Done when: every command in Verify exits 0
- Pattern to follow: `src/reload.rs` `reload_once` / `prepare`: validate first, swap only on success; tests like those in `tests/hot_reload.rs`

## Context
- phase-0001 is done; until this phase a reload drops the lists, because `prepare` compiles from `cfg.routing_input()`.
- Decided: `block_lists` is reloadable, like `allow` and `block`, so it is not added to `non_reloadable_changes` or `pin_non_reloadable`.
- Decided: the reloader's lock guards a private struct `Active { cfg: Config, block_lists: Option<Arc<BlocklistFiles>> }` instead of only `Config`. `Reloader::new` gets a `block_lists: Option<Arc<BlocklistFiles>>` parameter right after `active`.
- Decided: when the paths are unchanged, `prepare` reuses the running `BlocklistFiles`, and after a successful swap `reload_once` calls `refresh(&self.logger)` on it, so that `SIGHUP` picks up new files at once. When the paths changed, `prepare` calls `load_block_lists`; after a successful swap `reload_once` starts `spawn_refresh(REFRESH_INTERVAL, ...)` on the new files, but only when `tokio::runtime::Handle::try_current()` is `Ok` (unit tests call `reload_once` without a runtime). A rejected reload keeps the old lists and drops the new ones.
- The refresh task of the old files ends by itself once their last `Arc` is gone, so `run` must hand its `Arc` to the reloader and keep no other.
- `prepare` uses `cfg.routing_input_with(...)`; a `BlocklistError` maps to `ReloadError::Config(ConfigError::BlockLists(..))`.

## Scope
- In: `src/reload.rs`, `src/lib.rs`, `tests/hot_reload.rs`
- Out: `src/config.rs`, `src/import.rs`, `Cargo.toml`, `Cargo.lock`, `README.md`, `docs/`, `DOX.md`, other tests

## Sub-tasks
1. [done] Change `Reloader` in `src/reload.rs` and its caller in `src/lib.rs` as Context decides, and pass `None` in the existing tests that have no lists — done when: `cargo check --all-targets --locked` passes
2. [done] Add unit tests in `src/reload.rs`: a reload with unchanged paths keeps blocking and reuses the same `BlocklistFiles`; it reads a changed file at once; a changed `block_lists` replaces the lists; an emptied `block_lists` ends blocking, and `allow` alone is then an allowlist again; an invalid config keeps the old lists; `block_lists` is never reported as ignored — done when: `cargo test --locked --lib reload` passes
3. [done] Add end-to-end tests to `tests/hot_reload.rs`: with `--watch-config`, adding `block_lists` to `config.toml` starts to refuse a listed name while an open `CONNECT` tunnel to it stays up; and on Unix, `SIGHUP` after the list file was replaced by a rename refuses a new name. Extend the harness's `Proxy::start` to load the config's lists with `load_block_lists` — done when: `cargo test --locked --test hot_reload` passes three times in a row

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
for i in 1 2 3; do cargo test --locked --test hot_reload || exit 1; done
```

## Escalate when
- the engine API differs from what Context names, or a needed change belongs in the engine → stop, set Status: needs-human — reason: the missing or different item
- an existing test outside the files in scope fails, or an existing assertion would have to be weakened → stop, set Status: needs-human — reason: the test name and its output
- the same check still fails after two attempts → stop, set Status: needs-human — reason: the command and its output

## Log
- (append-only, one line per event)
- sub-task 1: `Reloader` guards `Active { cfg, block_lists }`; `run` hands its lists to the reloader and keeps the reloader alive, because without `--config` no reload task holds it
- sub-task 2: four unit tests added; the shared test helper loads the config's lists (none in the old tests)
- sub-task 3: two end-to-end tests added; both SIGHUP tests share a lock, because the signal reaches every handler in the test process
- phase verified; sub-task marks were written together at the end, not one by one

## Evidence
- (append-only: command → observed result)
- 1: `cargo check --all-targets --locked` → finished, no errors
- 2: `cargo test --locked --lib reload` → 18 passed, 0 failed
- 3: `cargo test --locked --test hot_reload`, three times → 10 passed each time
- Verify: `cargo fmt --check` → exit 0; `cargo clippy --all-targets --locked -- -D warnings` → exit 0; `cargo test --locked` → exit 0, 154 passed, 0 failed; `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK; the hot_reload loop → 10 passed, three times
- debug binary: SIGHUP after `block_lists` changed from a.txt to b.txt → a.invalid 403 to 502, b.invalid 502 to 403; list files replaced by a rename were refused after the 60 s refresh, both without `--config` and on the lists loaded by the reload
