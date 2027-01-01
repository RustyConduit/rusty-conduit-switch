# phase-0002 — Fail closed on bad hot-reload blocklists, bound watcher channel/debounce, and warn on tls_insecure_skip_verify (F-23, F-06, F-30)

- Status: done
- Owner: executor
- Depends on: none
- Goal: Reject hot-reloads when any newly added or changed `--block-list` file fails initial load, replace the unbounded watcher channel and add a max-wait debounce cap, and emit `WARN:` notices when any `https` profile sets `tls_insecure_skip_verify = true`.
- Done when: New unit and integration tests for fail-closed blocklist hot-reload, bounded watcher channel + max-wait debounce, and `tls_insecure_skip_verify` warnings (startup, `validate`, and hot-reload) pass under `cargo test --locked`.
- Pattern to follow: `src/lib.rs:339-342` (`check_files(&cfg.block_lists)`), `src/config.rs:1012-1035` (`mitm_tls_warnings`), and `src/reload.rs:307-315, 379-440`.

## Context
- In `src/reload.rs:307-311`, when `cfg.block_lists != active.cfg.block_lists`, `crate::load_block_lists` calls `BlocklistFiles::load`, which treats missing/unreadable/empty/>128 MiB files as non-fatal ("blocks nothing"). A hot-reload with a mistyped blocklist path therefore succeeds and drops previously active blocklists; worse, `Config::host_filter()` switches `allow` from allowlist mode to exception mode whenever `block_lists` is non-empty, turning an allowlist into allow-all.
- In `src/reload.rs:379-440`, `spawn_watcher` uses `mpsc::unbounded_channel::<()>()` and resets `tokio::time::sleep(debounce)` on every event with no max-wait deadline (allowing continuous writes to starve reloads indefinitely).
- Unlike `--mitm-insecure` / `--mitm-insecure-host`, `tls_insecure_skip_verify = true` on an `https` upstream profile currently emits zero warnings at startup, in `validate`, or during hot-reload.

## Scope
- In: `src/reload.rs`, `src/config.rs`, `src/lib.rs`, `tests/hot_reload.rs`
- Out: `src/import.rs`, `Cargo.toml`, `DOX.md`, `docs/`

## Sub-tasks
1. [done] In `Reloader::prepare` (`src/reload.rs:307-315`), when `cfg.block_lists != active.cfg.block_lists` and `!cfg.block_lists.is_empty()`, run `rusty_conduit_engine::cli_support::blocklists::check_files(&cfg.block_lists)` before loading and return an error (keeping the previous active snapshot and blocklists untouched) if any file fails validation — done when: a test in `src/reload.rs` or `tests/hot_reload.rs` confirms hot-reloading to a missing/unreadable/empty blocklist path fails and preserves the prior working blocklists (and prior `allow` allowlist).
2. [done] In `Reloader::spawn_watcher` (`src/reload.rs:379-440`), replace `mpsc::unbounded_channel::<()>()` with bounded `mpsc::channel::<()>(1)` (`let _ = tx.try_send(());`) and enforce a max-wait ceiling (`let max_wait = debounce.saturating_mul(10).max(Duration::from_secs(1));`) from the first event of a burst so continuous filesystem writes still trigger a reload within `max_wait` — done when: tests confirm coalescing and that continuous events faster than `debounce` still trigger a reload rather than starving indefinitely.
3. [done] Add `Config::upstream_tls_warnings(&self) -> Vec<String>` (or extend `mitm_tls_warnings()` / add a dedicated helper called alongside `mitm_tls_warnings()` in `src/lib.rs::log_startup`, `src/lib.rs::cmd_validate`, and `src/reload.rs::reload_once` when newly introduced) emitting a `WARN:` line listing every `https` profile with `tls_insecure_skip_verify = true` — done when: unit/integration tests confirm the warning is emitted at startup, in `validate`, and when enabled via hot-reload, and is absent when all `https` profiles verify TLS.
4. [done] Run phase verification — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked -- reload:: config::
cargo test --locked --test hot_reload
```

## Escalate when
- Any existing test in `src/reload.rs` or `tests/hot_reload.rs` intentionally hot-reloads to a missing/empty blocklist path expecting success → stop, set Status: needs-human — reason: name the test and assertion.

## Log
- (append-only, one line per event)
- sub-task 1: `Reloader::prepare` runs `check_files` on a changed, non-empty `block_lists` and returns the new `ReloadError::BlockListFiles`; 2 unit tests added
- sub-task 2: watcher uses `mpsc::channel(1)` + `try_send`; new `burst_end` helper caps the debounce at `max_wait` = max(10 × debounce, 1s); 3 unit tests and 1 integration test added
- sub-task 3: added `Config::upstream_tls_warnings`; shown by `log_startup`, `cmd_validate` (both via `lib.rs::tls_warnings`) and by `reload_once` when the warning is new; 3 unit tests added
- sub-task 4: ran `## Verify` from the project root, first try; no fix-ups needed

## Evidence
- (append-only: command → observed result)
- `cargo test --locked -- reload::` → 21 passed, 0 failed (incl. `reload_to_an_unusable_block_list_keeps_the_old_lists_and_allowlist`: missing, not a regular file, empty, >128 MiB)
- `cargo test --locked -- reload::` → 24 passed; `cargo test --locked --test hot_reload` → 11 passed, 4 runs in a row. Mutation checks (reverted): without the cap `watch_config_reloads_during_continuous_saves` fails; without the `check_files` result `reload_to_an_unusable_block_list_keeps_the_old_lists_and_allowlist` fails
- `cargo test --locked -- reload:: config::` → 70 passed, 0 failed (incl. `startup_and_validate_show_upstream_tls_warnings`, `reload_warns_once_about_a_new_insecure_https_profile`)
- `cargo fmt --check` → exit 0; `cargo clippy --all-targets --locked -- -D warnings` → exit 0; `cargo test --locked -- reload:: config::` → 70 passed, exit 0; `cargo test --locked --test hot_reload` → 11 passed, exit 0. Extra: full `cargo test --locked` → exit 0 (88 unit + 84 integration passed); `cargo doc` with `-D warnings` → exit 0
