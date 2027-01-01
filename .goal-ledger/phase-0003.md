# phase-0003 — Bound TOML config, passphrase, and password_file reads with zeroization (F-28, F-30)

- Status: done
- Owner: executor
- Depends on: phase-0002
- Goal: Bound `--config` TOML (4 MiB), `--mitm-ca-passphrase-file` (64 KiB), and profile `password_file` (64 KiB) reads to regular files with zeroization of secret file buffers so startup, `validate`, and hot-reload cannot hang on FIFOs or OOM on special/giant files even while pinned to engine v0.9.0.
- Done when: Offline `Cargo.lock` diff adds only `zeroize`, `check-pure-rust-crypto.py` prints `PURE_RUST_CRYPTO_OK`, and unit/integration tests prove oversized files, directories, and `/dev/zero` are rejected cleanly across startup, `validate`, and hot-reload.
- Pattern to follow: `rusty-conduit-ssh/src/config.rs` (`read_bounded`) and `rusty-conduit-ssh/src/lib.rs` (`resolved_mitm_options`).

## Context
- `FileConfig::load` (`src/config.rs:588-595`) uses unbounded `fs::read_to_string(path)`. During hot-reload, replacing `--config` with a FIFO blocks a blocking-pool thread indefinitely while holding `self.active: Mutex<Active>` (`src/reload.rs:246`).
- While pinned to `rusty-conduit-engine` v0.9.0, the engine's `MitmOptions::resolve_passphrase` and `ProfileConfig::resolve_password` still use unbounded `fs::read_to_string`. Checking/resolving passphrase and `password_file` paths through a bounded regular-file reader in `rusty-conduit-switch` protects the binary immediately.
- `zeroize = "1"` is already resolved to `1.9.2` in `Cargo.lock` (pure Rust, zero new crates).

## Scope
- In: `Cargo.toml`, `Cargo.lock`, `src/config.rs`, `src/lib.rs`, `src/reload.rs`
- Out: `src/import.rs`, `DOX.md`, `docs/`

## Sub-tasks
1. [done] Add `zeroize = "1"` to `Cargo.toml` and update `Cargo.lock` offline (`cargo check --offline`), confirming only `"zeroize"` is added under `rusty-conduit-switch` and `python3 scripts/check-pure-rust-crypto.py` prints `PURE_RUST_CRYPTO_OK` — done when: offline check and crypto check exit 0 with no new crates in `Cargo.lock`.
2. [done] Add `read_bounded(path, max_bytes)` in `src/config.rs` (pre-open `fs::metadata(path)?.is_file()`, `File::open`, post-open `file.metadata()?.is_file()`, preallocated `Zeroizing<Vec<u8>>`, `file.take(max_bytes + 1)`) and apply it to `FileConfig::load` (4 MiB cap) — done when: unit tests confirm oversized TOML files, directories, and (on Unix) `/dev/zero` are rejected cleanly by `FileConfig::load` and `Reloader::reload_once`.
3. [done] Add bounded passphrase-file (64 KiB) and profile `password_file` (64 KiB) pre-checks/resolution in `src/config.rs` + `src/lib.rs` + `src/reload.rs` (resolving `--mitm-ca-passphrase-file` into `MitmOptions.passphrase` with `passphrase_file = None` when MITM is enabled, and validating every profile's `password_file` with `read_bounded(..., 64 KiB)` before handing `RoutingInput` to `RoutingState::from_router` in startup, `preflight_checks`, and `Reloader::prepare`) — done when: unit tests prove oversized files, directories, and `/dev/zero` are rejected cleanly for both `--mitm-ca-passphrase-file` and profile `password_file` without leaking secret contents in error messages or `Debug`.
4. [done] Run phase verification — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked -- config:: reload::
cargo test --locked --test hot_reload
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- Adding `zeroize = "1"` changes any crate version in `Cargo.lock` beyond adding `"zeroize"` under `rusty-conduit-switch` → stop, set Status: needs-human — reason: paste the `Cargo.lock` diff.

## Log
- (append-only, one line per event)
- sub-task 1: added `zeroize = "1"` to `Cargo.toml`; lockfile updated offline
- sub-task 2: added `read_bounded` (`src/config.rs`), used by `FileConfig::load` with a 4 MiB cap; tests for the limit, a FIFO, a directory, `/dev/zero` and an oversized file, directly and through `Reloader::reload_once`
- sub-task 3: `read_secret_file` (64 KiB) in `src/config.rs`; `resolve_password_files` puts each `password_file` into the `RoutingInput` as `password` before `RoutingState::from_router` in `run`, `preflight_checks` and `Reloader::prepare`; `Config::resolved_mitm_options` does the same for the passphrase file in `run` and `preflight_checks` (MITM settings are not hot-reloadable)
- sub-task 4: ran `## Verify`; no fix-ups needed

## Evidence
- (append-only: command → observed result)
- `cargo check --offline` → `Finished`, exit 0; `git diff Cargo.lock` → one added line, `"zeroize"` under `rusty-conduit-switch`, no crate or version changed
- `python3 scripts/check-pure-rust-crypto.py` → `PURE_RUST_CRYPTO_OK`, exit 0
- `cargo test --locked --lib -- config:: reload::` → `74 passed; 0 failed`, including `config_file_must_be_a_regular_file_of_at_most_4_mib`, `read_bounded_does_not_block_on_a_fifo` and `unreadable_config_file_keeps_previous_snapshot`
- `cargo test --locked --lib` → `96 passed; 0 failed`, including `password_files_are_resolved_within_bounds`, `mitm_passphrase_file_is_resolved_within_bounds`, `bad_secret_files_fail_validate_and_startup` and `bad_password_file_keeps_previous_snapshot` (all also check that the secret is in no error, log or `Debug` text)
- built binary, `validate` and startup with a FIFO, `/dev/zero` or a directory as `--config`, and with a FIFO as `password_file` or `ca_passphrase_file` → exit 1 at once; `validate` names each as `not a regular file`
- `cargo fmt --check` → exit 0
- `cargo clippy --all-targets --locked -- -D warnings` → exit 0
- `cargo test --locked -- config:: reload::` → `77 passed; 0 failed`, exit 0
- `cargo test --locked --test hot_reload` → `11 passed; 0 failed`, exit 0
- `python3 scripts/check-pure-rust-crypto.py` → `PURE_RUST_CRYPTO_OK`, exit 0
- extra: full `cargo test --locked` → exit 0, no failures
