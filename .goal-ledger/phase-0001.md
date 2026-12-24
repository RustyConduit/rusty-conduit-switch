# phase-0001 — Move to engine v0.8.1 and current dependencies

- Status: done
- Owner: executor
- Depends on: none
- Goal: Every dependency is at its newest stable version on engine v0.8.1.
- Done when: the Verify block exits 0
- Pattern to follow: the previous engine bump: `git log --oneline -S'tag = "v0.8.0"' -- Cargo.toml`

## Context
Engine v0.8.1 only refreshes dependencies; it has no API change. rustls 0.23.48 and later mark `rustls::crypto::ring::default_provider` as deprecated,
because ring has no post-quantum key exchange. This project keeps ring on purpose (pure-Rust crypto; aws-lc is banned).
The version of rusty-conduit-switch itself does not change here.

## Scope
- In: Cargo.toml, Cargo.lock, DOX.md, src/, tests/ (only what an update forces)
- Out: .github/, Dockerfile, docs/, README.md, the `version` field in Cargo.toml

## Sub-tasks
1. [done] Pin rusty-conduit-engine to v0.8.1 in every entry of Cargo.toml and in the DOX.md line that names the pin — done when: `git grep -n 'v0\.8\.0' -- Cargo.toml DOX.md` finds nothing
2. [done] Set notify to 9 and the dev dependency base64 to 0.23, and keep the events src/reload.rs reacts to the same, then run `cargo update` — done when: `cargo update --dry-run --verbose` lists only crates that another dependency holds back
3. [done] Where this repo's own code or tests call `rustls::crypto::ring::default_provider`, put `#[allow(deprecated)]` on the smallest item, with the comment "`ring` is kept on purpose (pure-Rust crypto, no aws-lc)" — done when: clippy passes with -D warnings

## Verify
```sh
cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- a test needs its expected value changed → stop, set Status: needs-human — reason: the test, old and new value
- check-pure-rust-crypto.py reports a banned crate → stop, set Status: needs-human — reason: the crate and what pulls it in
- a library's changelog between the old and new version changes behaviour this repo relies on → stop, set Status: needs-human — reason: the entry and the file it touches

## Log
- (append-only, one line per event)
- sub-task 1: engine tag v0.8.0 -> v0.8.1 in Cargo.toml and the DOX.md Project Rules line
- sub-task 2: notify 6 -> 9 and dev dependency base64 0.22 -> 0.23 in Cargo.toml, then `cargo update`; src/reload.rs needed no edit
- sub-task 3: `#[allow(deprecated)]` with the agreed comment on the one `let` that calls `default_provider` (tests/upstream_proxies.rs, `https_server`)
- release notes: read notify 7.0.0 to 9.0.1 with its v8 to v9 guide, and base64 0.23; the other crate moves are the ones already read for rusty-conduit phase-0001. Nothing found that changes behaviour this repo's code, tests or docs rely on. No published notes found for socket2 0.6.6/0.6.7; small transitive crates not checked one by one
- for the reviewer: notify 9 can send rescan events without a path when the OS drops events; src/reload.rs filters by file name, so it ignores them. Left as is, because this phase keeps the reacted-to events the same
- for the reviewer: rustls 0.23.48/0.23.49 prefer P-384 key exchange (engine v0.8.1 release notes, M-29); rcgen 0.14.11 makes `KeyPair::generate()` P-384, which here affects only the test CA (tests/mitm_proxy.rs:74), as the engine pins MITM leaf keys to P-256 (engine src/mitm/signer.rs:135)

## Evidence
- (append-only: command → observed result)
- `git grep -n 'v0\.8\.0' -- Cargo.toml DOX.md` → no output
- `cargo update --dry-run --verbose` → "Locking 0 packages to highest compatible versions"; no held-back crate listed
- scratch program (not committed) running notify 6 and 9 with the `is_relevant` filter over 8 file actions, in a plain and a symlinked directory → 0 differences in whether a reload would trigger, on macOS and on Linux (rust:1-bookworm container); not run on Windows
- `cargo clippy --all-targets --locked -- -D warnings` → exit 0
- Verify block → exit 0; 141 tests passed, 0 failed; PURE_RUST_CRYPTO_OK
