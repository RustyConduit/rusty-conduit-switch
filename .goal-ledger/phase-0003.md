# phase-0003 — Bound TOML config, passphrase, and password_file reads with zeroization (F-28, F-30)

- Status: ongoing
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
1. [todo] Add `zeroize = "1"` to `Cargo.toml` and update `Cargo.lock` offline (`cargo check --offline`), confirming only `"zeroize"` is added under `rusty-conduit-switch` and `python3 scripts/check-pure-rust-crypto.py` prints `PURE_RUST_CRYPTO_OK` — done when: offline check and crypto check exit 0 with no new crates in `Cargo.lock`.
2. [todo] Add `read_bounded(path, max_bytes)` in `src/config.rs` (pre-open `fs::metadata(path)?.is_file()`, `File::open`, post-open `file.metadata()?.is_file()`, preallocated `Zeroizing<Vec<u8>>`, `file.take(max_bytes + 1)`) and apply it to `FileConfig::load` (4 MiB cap) — done when: unit tests confirm oversized TOML files, directories, and (on Unix) `/dev/zero` are rejected cleanly by `FileConfig::load` and `Reloader::reload_once`.
3. [todo] Add bounded passphrase-file (64 KiB) and profile `password_file` (64 KiB) pre-checks/resolution in `src/config.rs` + `src/lib.rs` + `src/reload.rs` (resolving `--mitm-ca-passphrase-file` into `MitmOptions.passphrase` with `passphrase_file = None` when MITM is enabled, and validating every profile's `password_file` with `read_bounded(..., 64 KiB)` before handing `RoutingInput` to `RoutingState::from_router` in startup, `preflight_checks`, and `Reloader::prepare`) — done when: unit tests prove oversized files, directories, and `/dev/zero` are rejected cleanly for both `--mitm-ca-passphrase-file` and profile `password_file` without leaking secret contents in error messages or `Debug`.
4. [todo] Run phase verification — done when: every command in `## Verify` exits 0.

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

## Evidence
- (append-only: command → observed result)
